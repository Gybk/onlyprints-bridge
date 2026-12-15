package publisher

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type memDedup map[uuid.UUID]time.Time

func (m memDedup) CheckAndAdd(id uuid.UUID, exp time.Time) (bool, error) {
	if _, ok := m[id]; ok {
		return true, nil
	}
	m[id] = exp
	return false, nil
}

type cmdFixture struct {
	sk      ed25519.PrivateKey
	kid     string
	device  uuid.UUID
	channel uuid.UUID
	now     time.Time
}

func newCmdFixture(t *testing.T) *cmdFixture {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &cmdFixture{sk: sk, kid: crypto.KeyID(pk), device: uuid.New(), channel: uuid.New(), now: time.UnixMilli(1_800_000_000_000).UTC()}
}

func (f *cmdFixture) verifier(d DedupStore) *Verifier {
	pk := f.sk.Public().(ed25519.PublicKey)
	return &Verifier{
		Keys: func(kid string) (ed25519.PublicKey, bool) {
			if kid == f.kid {
				return pk, true
			}
			return nil, false
		},
		DeviceID: f.device, ChannelID: f.channel, Now: func() time.Time { return f.now }, Dedup: d,
	}
}

func testToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *cmdFixture) start() bridgev1.StreamStartPayload {
	return bridgev1.StreamStartPayload{
		V: bridgev1.CommandPayloadVersion, Action: bridgev1.ActionStreamStart, CommandID: uuid.New(),
		DeviceID: f.device, ChannelID: f.channel, StreamID: uuid.New(), PrinterRef: "printer-1", Generation: 1,
		MediaPath: "p/0123456789abcdef0123456789abcdef", IngestEndpoint: "rtmps://ingest.example.test:1936",
		IngestToken: testToken(), IssuedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(25 * time.Second).UnixMilli(),
	}
}

func (f *cmdFixture) sign(t *testing.T, sk ed25519.PrivateKey, dst crypto.DST, kid string, v any) *crypto.SignedEnvelope {
	t.Helper()
	env, err := crypto.SignEnvelope(sk, dst, kid, v)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestVerifierAcceptsValidStartAndStop(t *testing.T) {
	f := newCmdFixture(t)
	v := f.verifier(memDedup{})
	p := f.start()
	cmd, err := v.Verify(f.sign(t, f.sk, crypto.DSTCommand, f.kid, p))
	if err != nil || cmd.Start == nil || cmd.Start.StreamID != p.StreamID {
		t.Fatalf("start: %v %+v", err, cmd)
	}
	stop := bridgev1.StreamStopPayload{V: 1, Action: bridgev1.ActionStreamStop, CommandID: uuid.New(), DeviceID: f.device,
		ChannelID: f.channel, StreamID: p.StreamID, Generation: 2, Reason: "owner_stop",
		IssuedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(25 * time.Second).UnixMilli()}
	cmd, err = v.Verify(f.sign(t, f.sk, crypto.DSTCommand, f.kid, stop))
	if err != nil || cmd.Stop == nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestVerifierRejections(t *testing.T) {
	f := newCmdFixture(t)
	_, otherSK, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name string
		env  func() *crypto.SignedEnvelope
		want error
	}{
		{"unknown kid", func() *crypto.SignedEnvelope {
			return f.sign(t, otherSK, crypto.DSTCommand, crypto.KeyID(otherSK.Public().(ed25519.PublicKey)), f.start())
		}, ErrUnknownKey},
		{"forged signature under known kid", func() *crypto.SignedEnvelope { return f.sign(t, otherSK, crypto.DSTCommand, f.kid, f.start()) }, nil},
		{"foreign DST", func() *crypto.SignedEnvelope { return f.sign(t, f.sk, crypto.DSTCommandResult, f.kid, f.start()) }, nil},
		{"wrong device", func() *crypto.SignedEnvelope {
			p := f.start()
			p.DeviceID = uuid.New()
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrWrongTarget},
		{"wrong channel", func() *crypto.SignedEnvelope {
			p := f.start()
			p.ChannelID = uuid.New()
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrWrongTarget},
		{"ttl over 30s", func() *crypto.SignedEnvelope {
			p := f.start()
			p.ExpiresAtMs = f.now.Add(31 * time.Second).UnixMilli()
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrExpired},
		{"expired", func() *crypto.SignedEnvelope {
			p := f.start()
			p.IssuedAtMs, p.ExpiresAtMs = f.now.Add(-40*time.Second).UnixMilli(), f.now.Add(-15*time.Second).UnixMilli()
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrExpired},
		{"issued in the future", func() *crypto.SignedEnvelope {
			p := f.start()
			p.IssuedAtMs, p.ExpiresAtMs = f.now.Add(10*time.Second).UnixMilli(), f.now.Add(20*time.Second).UnixMilli()
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrExpired},
		{"plain rtmp endpoint", func() *crypto.SignedEnvelope {
			p := f.start()
			p.IngestEndpoint = "rtmp://ingest.example.test:1935"
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrBadPayload},
		{"endpoint with path", func() *crypto.SignedEnvelope {
			p := f.start()
			p.IngestEndpoint = "rtmps://ingest.example.test:1936/p/other"
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrBadPayload},
		{"bad media path", func() *crypto.SignedEnvelope {
			p := f.start()
			p.MediaPath = "p/../admin"
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrBadPayload},
		{"short token", func() *crypto.SignedEnvelope {
			p := f.start()
			p.IngestToken = "abc"
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, p)
		}, ErrBadPayload},
		{"unknown field", func() *crypto.SignedEnvelope {
			p := f.start()
			m := map[string]any{"v": 1, "action": "stream.start", "command_id": p.CommandID, "device_id": p.DeviceID,
				"channel_id": p.ChannelID, "stream_id": p.StreamID, "printer_ref": p.PrinterRef, "generation": 1,
				"media_path": p.MediaPath, "ingest_endpoint": p.IngestEndpoint, "ingest_token": p.IngestToken,
				"issued_at_ms": p.IssuedAtMs, "expires_at_ms": p.ExpiresAtMs, "extra": true}
			return f.sign(t, f.sk, crypto.DSTCommand, f.kid, m)
		}, ErrBadPayload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.verifier(memDedup{}).Verify(tc.env())
			if err == nil {
				t.Fatal("accepted")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}

func TestVerifierIngestHostPin(t *testing.T) {
	f := newCmdFixture(t)
	v := f.verifier(memDedup{})
	v.IngestHosts = []string{"other.example.test"}
	if _, err := v.Verify(f.sign(t, f.sk, crypto.DSTCommand, f.kid, f.start())); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("err=%v", err)
	}
	v.IngestHosts = []string{"INGEST.example.test"}
	if _, err := v.Verify(f.sign(t, f.sk, crypto.DSTCommand, f.kid, f.start())); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierReplayAcrossRestart(t *testing.T) {
	f := newCmdFixture(t)
	dir := t.TempDir()
	now := func() time.Time { return f.now }
	d1, err := NewFileDedup(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	env := f.sign(t, f.sk, crypto.DSTCommand, f.kid, f.start())
	if _, err := f.verifier(d1).Verify(env); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier(d1).Verify(env); !errors.Is(err, ErrReplay) {
		t.Fatalf("same process replay: %v", err)
	}
	d2, err := NewFileDedup(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier(d2).Verify(env); !errors.Is(err, ErrReplay) {
		t.Fatalf("restart replay: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, "command_dedup.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("dedup file: %v %v", err, st)
	}
	if _, err := NewFileDedup("relative", now); err == nil {
		t.Fatal("relative state dir accepted")
	}
}
