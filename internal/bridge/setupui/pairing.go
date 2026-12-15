package setupui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"time"

	"github.com/google/uuid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

// Mirror the public wire fields without linking the control service.
type pairingState struct {
	PairingID  uuid.UUID `json:"pairing_id"`
	DeviceCode string    `json:"device_code"`
	UserCode   string    `json:"user_code"`
	ExpiresAt  time.Time `json:"expires_at"`
	challenge  pollResult
}

type pollResult struct {
	Status       string                 `json:"status"`
	DeviceID     uuid.UUID              `json:"device_id"`
	ChannelID    uuid.UUID              `json:"channel_id"`
	Version      uint64                 `json:"keyset_version"`
	ServerKeyset *crypto.SignedEnvelope `json:"server_keyset"`
}

var userCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
var errPair = errors.New("Не удалось привязать Bridge. Проверьте соединение и запросите новый код.")

func (s *Server) post(ctx context.Context, route string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return errPair
	}
	r, err := http.NewRequestWithContext(ctx, "POST", s.opts.ControlURL+"/api/v1/pairing/"+route, bytes.NewReader(body))
	if err != nil {
		return errPair
	}
	r.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(r)
	if err != nil {
		return errPair
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		return errors.New("Слишком много попыток. Повторите позже.")
	}
	if res.StatusCode == 401 {
		return errors.New("Код недействителен или истёк. Запросите новый код.")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 128<<10))
	if err != nil || res.StatusCode/100 != 2 || json.Unmarshal(b, out) != nil {
		return errPair
	}
	return nil
}

func (s *Server) start(ctx context.Context) (any, error) {
	if s.paired() {
		return nil, errors.New("Bridge уже привязан.")
	}
	if len(s.opts.Roots) == 0 {
		return nil, errors.New("В этой сборке нет доверенных ключей платформы. Установите официальный релиз Bridge.")
	}
	s.pair = pairingState{}
	var p pairingState
	err := s.post(ctx, "start", map[string]any{"device_pk": s.id.PublicKey, "alg": "Ed25519", "device_name": "OnlyPrints Bridge", "agent_version": s.opts.Version, "os_arch": runtime.GOOS + "/" + runtime.GOARCH}, &p)
	if err != nil {
		return nil, err
	}
	if p.PairingID == uuid.Nil || p.DeviceCode == "" || !userCode.MatchString(p.UserCode) || !time.Now().Before(p.ExpiresAt) {
		return nil, errPair
	}
	s.pair = p
	return map[string]string{"user_code": p.UserCode, "link": s.opts.ControlURL + "/admin?pair=" + p.UserCode, "fingerprint": s.id.KeyID()}, nil
}

func (s *Server) poll(ctx context.Context) (any, error) {
	p := &s.pair
	if !time.Now().Before(p.ExpiresAt) {
		return nil, errPair
	}
	var result pollResult
	if err := s.post(ctx, "poll", map[string]any{"pairing_id": p.PairingID, "device_code": p.DeviceCode}, &result); err != nil {
		return nil, err
	}
	switch result.Status {
	case "pending":
	case "awaiting_confirm":
		if result.ChannelID == uuid.Nil || result.Version == 0 || result.Version < s.id.KeysetVersion {
			return nil, errPair
		}
	default:
		return nil, errPair
	}
	p.challenge = result
	return map[string]string{"status": result.Status, "fingerprint": s.id.KeyID()}, nil
}

func (s *Server) confirm(ctx context.Context) (any, error) {
	p := s.pair
	c := p.challenge
	if c.Status != "awaiting_confirm" || !time.Now().Before(p.ExpiresAt) || s.paired() {
		return nil, errPair
	}
	signed, err := crypto.SignEnvelope(s.id.PrivateKey, crypto.DSTPairConfirm, s.id.KeyID(), map[string]any{
		"pairing_id": p.PairingID, "channel_id": c.ChannelID, "keyset_version": c.Version, "device_pk": s.id.PublicKey,
	})
	if err != nil {
		return nil, errPair
	}
	var result pollResult
	if err := s.post(ctx, "confirm", map[string]any{"pairing_id": p.PairingID, "device_code": p.DeviceCode, "signed_confirm": signed}, &result); err != nil {
		return nil, err
	}
	s.pair = pairingState{}
	ks, err := crypto.VerifyKeyset(s.opts.Roots, result.ServerKeyset, 0, time.Now())
	if err != nil || ks.Version != c.Version || result.Status != "preview" || result.ChannelID != c.ChannelID || result.DeviceID == uuid.Nil {
		return nil, errors.New("Ответ сервера или подпись ключей не прошли проверку. Привязка не сохранена.")
	}
	// Commit both identifiers and the rollback floor in one atomic state write.
	id := &identity.Identity{StateDir: s.id.StateDir, PrivateKey: s.id.PrivateKey, PublicKey: s.id.PublicKey, DeviceID: result.DeviceID, ChannelID: c.ChannelID, LastVerifiedTime: s.id.LastVerifiedTime}
	if id.RecordVerifiedHandshake(result.ServerKeyset, ks.Version, time.Time{}) != nil {
		return nil, errors.New("Не удалось сохранить привязку на диске.")
	}
	s.id = id
	return map[string]bool{"paired": true}, nil
}
