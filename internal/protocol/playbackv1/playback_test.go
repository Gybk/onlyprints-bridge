package playbackv1

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func keys(t *testing.T, b byte) *Keys {
	t.Helper()
	k, err := NewKeys(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestViewerCookie(t *testing.T) {
	k := keys(t, 1)
	v, sid, err := k.NewViewerSession()
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.VerifyViewerCookie(v)
	if err != nil || got != sid || !ValidSIDHash(sid) {
		t.Fatalf("verify own cookie: %v %q %q", err, got, sid)
	}
	if _, err := keys(t, 2).VerifyViewerCookie(v); !errors.Is(err, ErrInvalid) {
		t.Fatal("cookie accepted under another session_mac")
	}
	tampered := v[:len(v)-2] + "AA"
	for _, bad := range []string{"", "v1", "v2." + v[3:], tampered, v + ".x"} {
		if _, err := k.VerifyViewerCookie(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestGrant(t *testing.T) {
	k := keys(t, 1)
	_, sid, _ := k.NewViewerSession()
	_, other, _ := k.NewViewerSession()
	now := time.Unix(1_800_000_000, 0)
	g := Grant{ChannelID: uuid.New(), AccessVersion: 3, MediaPath: "p/0123456789abcdef0123456789abcdef", CnfSID: sid}
	tok, exp, err := k.IssueGrant(g, now)
	if err != nil || !exp.Equal(now.Add(GrantTTL)) {
		t.Fatal(err, exp)
	}
	if strings.Contains(tok, "0123456789abcdef") {
		t.Fatal("grant leaks media path")
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if bytes.Contains(payload, []byte("p/0123")) {
		t.Fatal("grant payload leaks media path")
	}
	out, err := k.VerifyGrant(tok, sid, now.Add(time.Minute))
	if err != nil || out.ChannelID != g.ChannelID || out.AccessVersion != 3 || out.MediaPath != g.MediaPath {
		t.Fatal(err, out)
	}
	if _, err := k.VerifyGrant(tok, other, now); !errors.Is(err, ErrBinding) {
		t.Fatal("grant accepted for another viewer session", err)
	}
	if _, err := k.VerifyGrant(tok, sid, now.Add(GrantTTL)); !errors.Is(err, ErrInvalid) {
		t.Fatal("expired grant accepted")
	}
	if _, err := keys(t, 2).VerifyGrant(tok, sid, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("forged grant accepted")
	}
	p, s, _ := strings.Cut(tok, ".")
	flipped := []byte(p)
	flipped[5] ^= 1
	if _, err := k.VerifyGrant(string(flipped)+"."+s, sid, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("tampered grant accepted")
	}
	for _, bad := range []Grant{
		{ChannelID: uuid.Nil, AccessVersion: 1, MediaPath: g.MediaPath, CnfSID: sid},
		{ChannelID: g.ChannelID, AccessVersion: 0, MediaPath: g.MediaPath, CnfSID: sid},
		{ChannelID: g.ChannelID, AccessVersion: 1, MediaPath: "p/../x", CnfSID: sid},
		{ChannelID: g.ChannelID, AccessVersion: 1, MediaPath: g.MediaPath, CnfSID: "abc"},
	} {
		if _, _, err := k.IssueGrant(bad, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("issued invalid grant %+v", bad)
		}
	}
}

func TestUnlistedGrant(t *testing.T) {
	k := keys(t, 1)
	_, sid, _ := k.NewViewerSession()
	_, other, _ := k.NewViewerSession()
	now := time.Unix(1_800_000_000, 0)
	cid := uuid.New()
	v, err := k.IssueUnlistedGrant(cid, 2, sid, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got, av, ok := k.VerifyUnlistedGrant(v, sid, now); !ok || got != cid || av != 2 {
		t.Fatal("own unlisted grant rejected")
	}
	if _, _, ok := k.VerifyUnlistedGrant(v, other, now); ok {
		t.Fatal("unlisted grant accepted for another viewer")
	}
	if _, _, ok := k.VerifyUnlistedGrant(v, sid, now.Add(time.Hour)); ok {
		t.Fatal("expired unlisted grant accepted")
	}
	tok, _, _ := k.IssueGrant(Grant{ChannelID: cid, AccessVersion: 2, MediaPath: "p/0123456789abcdef0123456789abcdef", CnfSID: sid}, now)
	if _, _, ok := k.VerifyUnlistedGrant(tok, sid, now); ok {
		t.Fatal("playback grant accepted as unlisted grant")
	}
	if _, err := k.VerifyGrant(v, sid, now); err == nil {
		t.Fatal("unlisted grant accepted as playback grant")
	}
}
