// Package playbackv1 defines the viewer session cookie (__Host-op_vs) and the
// short-lived PlaybackGrant shared by onlyprints-control (issuer) and
// onlyprints-media-edge (verifier).
package playbackv1

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

const (
	// ViewerCookieName binds playback to one browser on the single origin.
	ViewerCookieName = "__Host-op_vs"
	// GrantCookieName carries the grant for native HLS players that cannot set headers.
	GrantCookieName = "op_pg"
	// GrantHeaderName carries the grant for fetch-based WHEP signaling and hls.js.
	GrantHeaderName = "X-OP-Playback-Grant"
	// GrantTTL bounds the validity of a PlaybackGrant.
	GrantTTL = 300 * time.Second
	// ViewerCookieTTL bounds the anonymous viewer session.
	ViewerCookieTTL = 30 * 24 * time.Hour

	grantVersion     = 1
	viewerTagPrefix  = "OnlyPrints-v2/viewer-session"
	grantTagPrefix   = "OnlyPrints-v2/playback-grant"
	mediaPathSealKey = "OnlyPrints-v2/playback-grant/media-path"
	sidBytes         = 32
	maxGrantLen      = 2048
)

var (
	// ErrInvalid reports a malformed, forged or expired cookie or grant.
	ErrInvalid = errors.New("playbackv1: invalid token")
	// ErrBinding reports a grant that is valid but bound to another viewer session.
	ErrBinding = errors.New("playbackv1: grant bound to another viewer session")

	b64 = base64.RawURLEncoding.Strict()

	// MediaPathPattern is the only media path shape MediaMTX is configured to accept.
	MediaPathPattern = regexp.MustCompile(`^p/[0-9a-f]{32}$`)
)

// Keys holds the HKDF subkeys of session_mac used by playback.
type Keys struct {
	vid   [32]byte
	grant [32]byte
	seal  [32]byte
}

// NewKeys derives op-vid and op-grant subkeys from session_mac.
func NewKeys(sessionMAC []byte) (*Keys, error) {
	vid, err := crypto.DeriveSubkey(sessionMAC, crypto.DomainVID)
	if err != nil {
		return nil, err
	}
	grant, err := crypto.DeriveSubkey(sessionMAC, crypto.DomainGrant)
	if err != nil {
		return nil, err
	}
	k := &Keys{vid: vid, grant: grant}
	copy(k.seal[:], tag(grant, mediaPathSealKey, nil))
	return k, nil
}

func tag(key [32]byte, prefix string, msg []byte) []byte {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(prefix))
	m.Write([]byte{0})
	m.Write(msg)
	return m.Sum(nil)
}

// SIDHash returns hex(SHA-256(viewer_session_id)), the cnf_sid of a grant.
func SIDHash(sid []byte) string {
	sum := sha256.Sum256(sid)
	return hex.EncodeToString(sum[:])
}

// ValidSIDHash reports whether s is a lowercase hex SHA-256 digest.
func ValidSIDHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// NewViewerSession mints a fresh 256-bit viewer session and its cookie value.
func (k *Keys) NewViewerSession() (cookieValue, sidHash string, err error) {
	sid := make([]byte, sidBytes)
	if _, err = rand.Read(sid); err != nil {
		return "", "", err
	}
	return "v1." + b64.EncodeToString(sid) + "." + b64.EncodeToString(tag(k.vid, viewerTagPrefix, sid)), SIDHash(sid), nil
}

// VerifyViewerCookie authenticates a __Host-op_vs value and returns its cnf_sid.
func (k *Keys) VerifyViewerCookie(value string) (string, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return "", ErrInvalid
	}
	sid, err1 := b64.DecodeString(parts[1])
	mac, err2 := b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(sid) != sidBytes || !hmac.Equal(mac, tag(k.vid, viewerTagPrefix, sid)) {
		return "", ErrInvalid
	}
	return SIDHash(sid), nil
}

// Grant is the authenticated content of a PlaybackGrant.
type Grant struct {
	ChannelID     uuid.UUID
	AccessVersion int64
	MediaPath     string
	CnfSID        string
	ExpiresAt     time.Time
}

type grantWire struct {
	V             int       `json:"v"`
	ChannelID     uuid.UUID `json:"cid"`
	AccessVersion int64     `json:"av"`
	MediaPath     []byte    `json:"mp"`
	CnfSID        string    `json:"cnf"`
	IssuedAt      int64     `json:"iat"`
	ExpiresAt     int64     `json:"exp"`
}

func (k *Keys) sealAAD(g grantWire) (string, string) {
	return g.ChannelID.String(), g.CnfSID
}

// IssueGrant signs a grant valid for GrantTTL. The media path is sealed so the
// viewer never learns the internal MediaMTX path.
func (k *Keys) IssueGrant(g Grant, now time.Time) (string, time.Time, error) {
	if g.ChannelID == uuid.Nil || g.AccessVersion <= 0 || !MediaPathPattern.MatchString(g.MediaPath) || !ValidSIDHash(g.CnfSID) {
		return "", time.Time{}, ErrInvalid
	}
	exp := now.Add(GrantTTL).Truncate(time.Second)
	w := grantWire{V: grantVersion, ChannelID: g.ChannelID, AccessVersion: g.AccessVersion, CnfSID: g.CnfSID, IssuedAt: now.Unix(), ExpiresAt: exp.Unix()}
	row, scope := k.sealAAD(w)
	sealed, err := crypto.SealField(k.seal, 1, "playback_grants", "media_path", row, scope, []byte(g.MediaPath))
	if err != nil {
		return "", time.Time{}, err
	}
	w.MediaPath = sealed
	payload, err := json.Marshal(w)
	if err != nil {
		return "", time.Time{}, err
	}
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(tag(k.grant, grantTagPrefix, payload)), exp, nil
}

// VerifyGrant checks the HMAC, expiry and cnf_sid binding of a grant.
func (k *Keys) VerifyGrant(token, cnfSID string, now time.Time) (Grant, error) {
	if len(token) == 0 || len(token) > maxGrantLen {
		return Grant{}, ErrInvalid
	}
	p, s, ok := strings.Cut(token, ".")
	if !ok {
		return Grant{}, ErrInvalid
	}
	payload, err1 := b64.DecodeString(p)
	mac, err2 := b64.DecodeString(s)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, tag(k.grant, grantTagPrefix, payload)) {
		return Grant{}, ErrInvalid
	}
	var w grantWire
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&w) != nil || dec.More() || w.V != grantVersion || w.ChannelID == uuid.Nil || w.AccessVersion <= 0 {
		return Grant{}, ErrInvalid
	}
	if !now.Before(time.Unix(w.ExpiresAt, 0)) || w.ExpiresAt-w.IssuedAt > int64(GrantTTL/time.Second) {
		return Grant{}, ErrInvalid
	}
	if !hmac.Equal([]byte(w.CnfSID), []byte(cnfSID)) {
		return Grant{}, ErrBinding
	}
	row, scope := k.sealAAD(w)
	mp, err := crypto.OpenField(k.seal, 1, "playback_grants", "media_path", row, scope, w.MediaPath)
	if err != nil || !MediaPathPattern.Match(mp) {
		return Grant{}, ErrInvalid
	}
	return Grant{ChannelID: w.ChannelID, AccessVersion: w.AccessVersion, MediaPath: string(mp), CnfSID: w.CnfSID, ExpiresAt: time.Unix(w.ExpiresAt, 0)}, nil
}

const unlistedTagPrefix = "OnlyPrints-v2/unlisted-grant"

type unlistedWire struct {
	ChannelID     uuid.UUID `json:"cid"`
	AccessVersion int64     `json:"av"`
	CnfSID        string    `json:"cnf"`
	ExpiresAt     int64     `json:"exp"`
}

// IssueUnlistedGrant binds an unlisted channel (#k= exchange) to a viewer session.
func (k *Keys) IssueUnlistedGrant(channelID uuid.UUID, accessVersion int64, cnfSID string, exp time.Time) (string, error) {
	if channelID == uuid.Nil || accessVersion <= 0 || !ValidSIDHash(cnfSID) {
		return "", ErrInvalid
	}
	payload, err := json.Marshal(unlistedWire{ChannelID: channelID, AccessVersion: accessVersion, CnfSID: cnfSID, ExpiresAt: exp.Unix()})
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(tag(k.grant, unlistedTagPrefix, payload)), nil
}

// VerifyUnlistedGrant returns the channel and access version of a valid unlisted grant.
func (k *Keys) VerifyUnlistedGrant(value, cnfSID string, now time.Time) (uuid.UUID, int64, bool) {
	p, s, ok := strings.Cut(value, ".")
	if !ok || len(value) > maxGrantLen {
		return uuid.Nil, 0, false
	}
	payload, err1 := b64.DecodeString(p)
	mac, err2 := b64.DecodeString(s)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, tag(k.grant, unlistedTagPrefix, payload)) {
		return uuid.Nil, 0, false
	}
	var w unlistedWire
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&w) != nil || w.ChannelID == uuid.Nil || w.AccessVersion <= 0 || !now.Before(time.Unix(w.ExpiresAt, 0)) ||
		!hmac.Equal([]byte(w.CnfSID), []byte(cnfSID)) {
		return uuid.Nil, 0, false
	}
	return w.ChannelID, w.AccessVersion, true
}
