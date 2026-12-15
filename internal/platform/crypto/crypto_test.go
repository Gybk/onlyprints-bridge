package crypto

import (
	"bytes"
	"crypto/ed25519"
	stdhkdf "crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

// ---------- helpers ----------

func mustKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk
}

func randKey32(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// rawEnvelope signs arbitrary bytes, bypassing json.Marshal, to craft hostile payloads.
func rawEnvelope(sk ed25519.PrivateKey, dst DST, kid string, payload []byte) *SignedEnvelope {
	return &SignedEnvelope{
		KID:        kid,
		RawPayload: append(json.RawMessage(nil), payload...),
		Sig:        ed25519.Sign(sk, DomainMessage(dst, payload)),
	}
}

type testCommand struct {
	CommandID string `json:"command_id"`
	Action    string `json:"action"`
	Cycles    int    `json:"cycles"`
}

// ---------- DST / framing ----------

func TestDSTConstants(t *testing.T) {
	want := map[DST]string{
		DSTServerKeyset:     "OnlyPrints-v2/server-keyset",
		DSTBridgeAuthClient: "OnlyPrints-v2/bridge-auth/client",
		DSTBridgeAuthServer: "OnlyPrints-v2/bridge-auth/server",
		DSTPairConfirm:      "OnlyPrints-v2/pair-confirm",
		DSTCommand:          "OnlyPrints-v2/command",
		DSTCommandResult:    "OnlyPrints-v2/command-result",
		DSTReleaseManifest:  "OnlyPrints-v2/release-manifest",
	}
	for d, s := range want {
		if string(d) != s {
			t.Errorf("DST %q != %q", d, s)
		}
		if !d.Valid() {
			t.Errorf("DST %q not valid", d)
		}
	}
	if DST("OnlyPrints-v2/other").Valid() || DST("").Valid() {
		t.Error("unknown DST reported valid")
	}
}

func TestDomainMessage(t *testing.T) {
	got := DomainMessage(DSTCommand, []byte(`{"a":1}`))
	want := append([]byte("OnlyPrints-v2/command\x00"), `{"a":1}`...)
	if !bytes.Equal(got, want) {
		t.Fatalf("DomainMessage = %q, want %q", got, want)
	}
}

func TestLengthPrefixed(t *testing.T) {
	got, err := LengthPrefixed([]byte("ab"), nil, []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 2, 'a', 'b', 0, 0, 0, 1, 'c'}
	if !bytes.Equal(got, want) {
		t.Fatalf("LengthPrefixed = %x, want %x", got, want)
	}
	a, _ := LengthPrefixed([]byte("a"), []byte("bc"))
	b, _ := LengthPrefixed([]byte("ab"), []byte("c"))
	if bytes.Equal(a, b) {
		t.Fatal("length-prefix collision: a|bc == ab|c")
	}
	if _, err := LengthPrefixed(make([]byte, 65535)); err != nil {
		t.Fatalf("65535-byte part rejected: %v", err)
	}
	if _, err := LengthPrefixed(make([]byte, 65536)); err == nil {
		t.Fatal("65536-byte part accepted")
	}
}

// ---------- signed envelopes (Review Focus #2) ----------

func TestEnvelopeRoundTrip(t *testing.T) {
	pk, sk := mustKey(t)
	in := testCommand{CommandID: "c-1", Action: "blink", Cycles: 2}
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", in)
	if err != nil {
		t.Fatal(err)
	}
	if env.KID != "cmd-1" || len(env.Sig) != ed25519.SignatureSize {
		t.Fatalf("bad envelope: %+v", env)
	}
	out, err := VerifyAndDecode[testCommand](pk, DSTCommand, env)
	if err != nil {
		t.Fatalf("VerifyAndDecode: %v", err)
	}
	if out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestEnvelopeJSONWireRoundTrip(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c<&>", Action: "blink"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var back SignedEnvelope
	if err := json.Unmarshal(wire, &back); err != nil {
		t.Fatalf("unmarshal wire: %v (%s)", err, wire)
	}
	if !bytes.Equal(back.RawPayload, env.RawPayload) {
		t.Fatalf("payload bytes changed on the wire: %q vs %q", back.RawPayload, env.RawPayload)
	}
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, &back); err != nil {
		t.Fatalf("verify after wire round trip: %v", err)
	}
}

func TestEnvelopeWireRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"unknown field":   `{"kid":"k","payload":"e30","sig":"AA","extra":1}`,
		"bad base64":      `{"kid":"k","payload":"***","sig":"AA"}`,
		"padded base64":   `{"kid":"k","payload":"e30=","sig":"AA"}`,
		"trailing data":   `{"kid":"k","payload":"e30","sig":"AA"} {}`,
		"payload not str": `{"kid":"k","payload":{},"sig":"AA"}`,
	}
	for name, s := range cases {
		var env SignedEnvelope
		if err := json.Unmarshal([]byte(s), &env); err == nil {
			t.Errorf("%s: accepted %s", name, s)
		}
	}
}

func TestEnvelopeTamperedPayloadRejected(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c-1", Action: "blink", Cycles: 1})
	if err != nil {
		t.Fatal(err)
	}
	for i := range env.RawPayload {
		bad := *env
		bad.RawPayload = append(json.RawMessage(nil), env.RawPayload...)
		bad.RawPayload[i] ^= 0x01
		if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, &bad); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("byte %d flip: err=%v, want ErrBadSignature", i, err)
		}
	}
}

func TestEnvelopeSemanticallyEqualReencodingRejected(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c-1", Action: "blink", Cycles: 1})
	if err != nil {
		t.Fatal(err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, env.RawPayload, "", "  "); err != nil {
		t.Fatal(err)
	}
	bad := *env
	bad.RawPayload = pretty.Bytes()
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, &bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("re-indented payload: err=%v, want ErrBadSignature", err)
	}
}

func TestEnvelopeSignatureTamperAndWrongKey(t *testing.T) {
	pk, sk := mustKey(t)
	otherPK, _ := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c-1"})
	if err != nil {
		t.Fatal(err)
	}
	bad := *env
	bad.Sig = append([]byte(nil), env.Sig...)
	bad.Sig[10] ^= 0x80
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, &bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered sig: %v", err)
	}
	if _, err := VerifyAndDecode[testCommand](otherPK, DSTCommand, env); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestEnvelopeWrongDSTRejected(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []DST{DSTBridgeAuthClient, DSTBridgeAuthServer, DSTCommandResult, DSTServerKeyset, DSTPairConfirm, DSTReleaseManifest} {
		if _, err := VerifyAndDecode[testCommand](pk, d, env); !errors.Is(err, ErrBadSignature) {
			t.Errorf("verify with %s: err=%v, want ErrBadSignature", d, err)
		}
	}
	if _, err := VerifyAndDecode[testCommand](pk, DST("OnlyPrints-v2/unknown"), env); err == nil {
		t.Error("unknown DST accepted on verify")
	}
	if _, err := SignEnvelope(sk, DST("OnlyPrints-v2/unknown"), "k", 1); err == nil {
		t.Error("unknown DST accepted on sign")
	}
}

func TestEnvelopeVerifiesBeforeDecoding(t *testing.T) {
	pk, sk := mustKey(t)
	// Invalid JSON with a bogus signature must fail on the signature, never reach the decoder.
	bogus := &SignedEnvelope{KID: "k", RawPayload: json.RawMessage(`{not json`), Sig: make([]byte, ed25519.SignatureSize)}
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, bogus); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bogus sig over invalid JSON: err=%v, want ErrBadSignature", err)
	}
	// The same invalid JSON with a valid signature fails in decoding.
	signed := rawEnvelope(sk, DSTCommand, "k", []byte(`{not json`))
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, signed); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("valid sig over invalid JSON: err=%v, want ErrMalformedPayload", err)
	}
}

func TestEnvelopeUnknownFieldRejected(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", map[string]any{"command_id": "c-1", "action": "blink", "heat_bed": 110})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, env); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("unknown field: err=%v, want ErrMalformedPayload", err)
	}
}

func TestEnvelopeTrailingGarbageRejected(t *testing.T) {
	pk, sk := mustKey(t)
	for _, payload := range []string{
		`{"command_id":"a"} {"command_id":"b"}`,
		`{"command_id":"a"}garbage`,
		`{"command_id":"a"}}`,
		`{"command_id":"a"} null`,
	} {
		env := rawEnvelope(sk, DSTCommand, "k", []byte(payload))
		if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, env); !errors.Is(err, ErrMalformedPayload) {
			t.Errorf("payload %q: err=%v, want ErrMalformedPayload", payload, err)
		}
	}
	env := rawEnvelope(sk, DSTCommand, "k", []byte(" {\"command_id\":\"a\"} \n"))
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, env); err != nil {
		t.Errorf("surrounding whitespace rejected: %v", err)
	}
}

func TestEnvelopeDuplicateKeysRejected(t *testing.T) {
	pk, sk := mustKey(t)
	for _, payload := range []string{
		`{"command_id":"a","action":"blink","action":"heat"}`,
		`{"command_id":"a","Action":"blink","action":"heat"}`,
		`{"command_id":"a","nested":{"x":1,"x":2}}`,
		`[{"a":1,"a":2}]`,
	} {
		env := rawEnvelope(sk, DSTCommand, "k", []byte(payload))
		_, err := VerifyAndDecode[any](pk, DSTCommand, env)
		if !errors.Is(err, ErrMalformedPayload) || !strings.Contains(err.Error(), "duplicate object key") {
			t.Errorf("payload %q: err=%v, want duplicate-key ErrMalformedPayload", payload, err)
		}
	}
	for _, payload := range []string{`{"a":{"x":1},"b":{"x":2}}`, `[{"a":1},{"a":2}]`} {
		ok := rawEnvelope(sk, DSTCommand, "k", []byte(payload))
		if _, err := VerifyAndDecode[any](pk, DSTCommand, ok); err != nil {
			t.Errorf("payload %q without duplicates rejected: %v", payload, err)
		}
	}
}

func TestEnvelopeNestingLimit(t *testing.T) {
	pk, sk := mustKey(t)
	nested := func(n int) []byte {
		return []byte(strings.Repeat("[", n) + strings.Repeat("]", n))
	}
	if _, err := VerifyAndDecode[any](pk, DSTCommand, rawEnvelope(sk, DSTCommand, "k", nested(64))); err != nil {
		t.Fatalf("64 nested containers rejected: %v", err)
	}
	_, err := VerifyAndDecode[any](pk, DSTCommand, rawEnvelope(sk, DSTCommand, "k", nested(65)))
	if !errors.Is(err, ErrMalformedPayload) || !strings.Contains(err.Error(), "nesting") {
		t.Fatalf("65 nested containers: err=%v, want nesting ErrMalformedPayload", err)
	}
	obj := strings.Repeat(`{"a":`, 65) + "1" + strings.Repeat("}", 65)
	if _, err := VerifyAndDecode[any](pk, DSTCommand, rawEnvelope(sk, DSTCommand, "k", []byte(obj))); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("65 nested objects: err=%v", err)
	}
}

func TestEnvelopeKIDValidation(t *testing.T) {
	pk, sk := mustKey(t)
	bad := []string{"", strings.Repeat("k", MaxKIDLen+1), "has space", "tab\tkid", "nl\nkid", "del\x7f", "ключ"}
	for _, kid := range bad {
		if _, err := SignEnvelope(sk, DSTCommand, kid, 1); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("SignEnvelope kid %q: err=%v", kid, err)
		}
		if _, err := VerifyAndDecode[int](pk, DSTCommand, rawEnvelope(sk, DSTCommand, kid, []byte("1"))); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("VerifyAndDecode kid %q: err=%v", kid, err)
		}
		wire, _ := json.Marshal(rawEnvelope(sk, DSTCommand, kid, []byte("1")))
		var env SignedEnvelope
		if err := json.Unmarshal(wire, &env); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("UnmarshalJSON kid %q: err=%v", kid, err)
		}
	}
	if _, err := SignEnvelope(sk, DSTCommand, strings.Repeat("k", MaxKIDLen), 1); err != nil {
		t.Errorf("kid of exactly %d chars rejected: %v", MaxKIDLen, err)
	}
}

func TestEnvelopeWireBase64Strictness(t *testing.T) {
	_, sk := mustKey(t)
	good, err := json.Marshal(rawEnvelope(sk, DSTCommand, "k", []byte(`{"a":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]string
	if err := json.Unmarshal(good, &w); err != nil {
		t.Fatal(err)
	}
	mutate := func(field, val string) []byte {
		m := map[string]string{"kid": w["kid"], "payload": w["payload"], "sig": w["sig"]}
		m[field] = val
		b, _ := json.Marshal(m)
		return b
	}
	cases := map[string][]byte{
		"CRLF in payload":       mutate("payload", w["payload"][:4]+"\r\n"+w["payload"][4:]),
		"LF in sig":             mutate("sig", w["sig"][:10]+"\n"+w["sig"][10:]),
		"std alphabet":          mutate("payload", strings.ReplaceAll(strings.ReplaceAll(w["payload"], "-", "+"), "_", "/")+"+/"),
		"padding":               mutate("payload", w["payload"]+"=="),
		"empty payload":         mutate("payload", ""),
		"short sig":             mutate("sig", w["sig"][:85]),
		"long sig":              mutate("sig", w["sig"]+"AAAA"),
		"oversized payload b64": mutate("payload", strings.Repeat("A", base64.RawURLEncoding.EncodedLen(MaxEnvelopePayloadSize)+4)),
		"oversized envelope":    []byte(`{"kid":"k","payload":"e30","sig":"` + strings.Repeat("A", 200000) + `"}`),
	}
	for name, data := range cases {
		var env SignedEnvelope
		if err := json.Unmarshal(data, &env); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s: err=%v, want ErrInvalidEnvelope", name, err)
		}
	}
	var env SignedEnvelope
	if err := json.Unmarshal(good, &env); err != nil {
		t.Fatalf("well-formed envelope rejected: %v", err)
	}
}

func TestEnvelopeRejectsWeakPublicKeys(t *testing.T) {
	_, sk := mustKey(t)
	env := rawEnvelope(sk, DSTCommand, "k", []byte("1"))
	for name, pk := range weakPublicKeys(t) {
		if _, err := VerifyAndDecode[int](ed25519.PublicKey(pk), DSTCommand, env); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s: err=%v, want ErrInvalidEnvelope", name, err)
		}
	}
}

// ---------- public key validation ----------

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// weakPublicKeys returns encodings that must never be accepted as Ed25519 public keys.
func weakPublicKeys(t *testing.T) map[string][]byte {
	t.Helper()
	keys := map[string][]byte{
		"zero (order 4)":            make([]byte, 32),
		"identity 0100..00":         mustHex(t, "0100000000000000000000000000000000000000000000000000000000000000"),
		"order 2 (y=p-1)":           mustHex(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"order 4 (x sign set)":      mustHex(t, "0000000000000000000000000000000000000000000000000000000000000080"),
		"order 8 a":                 mustHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
		"order 8 a (x sign set)":    mustHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
		"order 8 b":                 mustHex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
		"order 8 b (x sign set)":    mustHex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
		"non-canonical zero (y=p)":  mustHex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"non-canonical one (y=p+1)": mustHex(t, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"short":                     make([]byte, 31),
		"long":                      make([]byte, 33),
	}
	// First y that is not on the curve.
	for y := byte(2); y < 255; y++ {
		enc := make([]byte, 32)
		enc[0] = y
		if _, err := new(edwards25519.Point).SetBytes(enc); err != nil {
			keys[fmt.Sprintf("off-curve y=%d", y)] = enc
			break
		}
	}
	// Non-canonical encoding (y+p) of a prime-order point with small y.
	for y := byte(2); y < 19; y++ {
		enc := make([]byte, 32)
		enc[0] = y
		p, err := new(edwards25519.Point).SetBytes(enc)
		if err != nil || new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
			continue
		}
		nc := mustHex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
		nc[0] += y
		keys[fmt.Sprintf("non-canonical y=%d+p", y)] = nc
		break
	}
	return keys
}

func TestValidatePublicKey(t *testing.T) {
	for i := range 32 {
		pk, _ := mustKey(t)
		if err := ValidatePublicKey(pk); err != nil {
			t.Fatalf("generated key %d rejected: %v", i, err)
		}
	}
	weak := weakPublicKeys(t)
	if len(weak) < 14 {
		t.Fatalf("weak key corpus incomplete: %d entries", len(weak))
	}
	for name, pk := range weak {
		if err := ValidatePublicKey(pk); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("%s: err=%v, want ErrInvalidPublicKey", name, err)
		}
	}
}

func TestEnvelopeStructuralRejections(t *testing.T) {
	pk, sk := mustKey(t)
	env, err := SignEnvelope(sk, DSTCommand, "cmd-1", testCommand{CommandID: "c-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, nil); err == nil {
		t.Error("nil envelope accepted")
	}
	if _, err := VerifyAndDecode[testCommand](pk[:31], DSTCommand, env); err == nil {
		t.Error("short public key accepted")
	}
	short := *env
	short.Sig = env.Sig[:63]
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, &short); err == nil {
		t.Error("short signature accepted")
	}
	empty := rawEnvelope(sk, DSTCommand, "k", nil)
	if _, err := VerifyAndDecode[testCommand](pk, DSTCommand, empty); err == nil {
		t.Error("empty payload accepted")
	}
	huge := rawEnvelope(sk, DSTCommand, "k", []byte(`"`+strings.Repeat("a", MaxEnvelopePayloadSize)+`"`))
	if _, err := VerifyAndDecode[string](pk, DSTCommand, huge); err == nil {
		t.Error("oversized payload accepted")
	}
	if _, err := SignEnvelope(sk[:32], DSTCommand, "k", 1); err == nil {
		t.Error("short private key accepted")
	}
	if _, err := SignEnvelope(sk, DSTCommand, "", 1); err == nil {
		t.Error("empty kid accepted")
	}
	if _, err := SignEnvelope(sk, DSTCommand, "k", func() {}); err == nil {
		t.Error("unmarshalable value accepted")
	}
}

// ---------- server keyset ----------

func testKeyset(t *testing.T, now time.Time) ServerKeyset {
	t.Helper()
	cmdPK, _ := mustKey(t)
	authPK, _ := mustKey(t)
	return ServerKeyset{
		Version:        5,
		IssuedAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(30 * 24 * time.Hour),
		CmdSigningKeys: map[string][]byte{"cmd-2026-12": cmdPK},
		BridgeAuthKeys: map[string][]byte{"auth-2026-12": authPK},
	}
}

func TestKeysetActiveAndBackupRoot(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	activePK, activeSK := mustKey(t)
	backupPK, backupSK := mustKey(t)
	roots := []ed25519.PublicKey{activePK, backupPK}
	ks := testKeyset(t, now)

	for name, sk := range map[string]ed25519.PrivateKey{"active": activeSK, "backup": backupSK} {
		env, err := SignKeyset(sk, ks)
		if err != nil {
			t.Fatalf("%s: SignKeyset: %v", name, err)
		}
		got, err := VerifyKeyset(roots, env, 4, now)
		if err != nil {
			t.Fatalf("%s: VerifyKeyset: %v", name, err)
		}
		if got.Version != 5 || !bytes.Equal(got.CmdSigningKeys["cmd-2026-12"], ks.CmdSigningKeys["cmd-2026-12"]) {
			t.Fatalf("%s: unexpected keyset %+v", name, got)
		}
	}
}

func TestKeysetForeignRootRejected(t *testing.T) {
	now := time.Now()
	rootPK, _ := mustKey(t)
	_, foreignSK := mustKey(t)
	env, err := SignKeyset(foreignSK, testKeyset(t, now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK}, env, 0, now); err == nil {
		t.Fatal("keyset signed by foreign root accepted")
	}
	// Relabelling the kid to the trusted root must not help.
	env.KID = KeyID(rootPK)
	if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK}, env, 0, now); err == nil {
		t.Fatal("relabelled foreign keyset accepted")
	}
	if _, err := VerifyKeyset(nil, env, 0, now); err == nil {
		t.Fatal("empty root set accepted")
	}
	if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK[:10]}, env, 0, now); err == nil {
		t.Fatal("malformed root key accepted")
	}
}

func TestKeysetExpiry(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	rootPK, rootSK := mustKey(t)
	ks := testKeyset(t, now)
	env, err := SignKeyset(rootSK, ks)
	if err != nil {
		t.Fatal(err)
	}
	roots := []ed25519.PublicKey{rootPK}
	if _, err := VerifyKeyset(roots, env, 0, ks.ExpiresAt); err == nil {
		t.Fatal("keyset accepted exactly at expiry (now == ExpiresAt)")
	}
	if _, err := VerifyKeyset(roots, env, 0, ks.ExpiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("keyset rejected 1ns before expiry: %v", err)
	}
	if _, err := VerifyKeyset(roots, env, 0, ks.IssuedAt); err != nil {
		t.Fatalf("keyset rejected at IssuedAt: %v", err)
	}
	if _, err := VerifyKeyset(roots, env, 0, ks.IssuedAt.Add(-time.Nanosecond)); err == nil {
		t.Fatal("keyset accepted before IssuedAt (IssuedAt > now)")
	}
	if _, err := VerifyKeyset(roots, env, 0, ks.ExpiresAt.Add(time.Nanosecond)); err == nil {
		t.Fatal("expired keyset accepted")
	}
}

func TestKeysetRollbackRejected(t *testing.T) {
	now := time.Now()
	rootPK, rootSK := mustKey(t)
	env, err := SignKeyset(rootSK, testKeyset(t, now)) // version 5
	if err != nil {
		t.Fatal(err)
	}
	roots := []ed25519.PublicKey{rootPK}
	for _, minV := range []uint64{5, 6, 1 << 40} {
		if _, err := VerifyKeyset(roots, env, minV, now); err == nil {
			t.Errorf("version 5 accepted with minVersion %d", minV)
		}
	}
	if _, err := VerifyKeyset(roots, env, 4, now); err != nil {
		t.Errorf("version 5 rejected with minVersion 4: %v", err)
	}
}

func TestKeysetWrongDSTRejected(t *testing.T) {
	now := time.Now()
	rootPK, rootSK := mustKey(t)
	payload, err := json.Marshal(testKeyset(t, now))
	if err != nil {
		t.Fatal(err)
	}
	env := rawEnvelope(rootSK, DSTCommand, KeyID(rootPK), payload)
	if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK}, env, 0, now); err == nil {
		t.Fatal("keyset signed under DST(command) accepted")
	}
}

func TestKeysetShapeValidation(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	rootPK, rootSK := mustKey(t)
	roots := []ed25519.PublicKey{rootPK}
	mutations := map[string]func(*ServerKeyset){
		"issued after expiry": func(k *ServerKeyset) { k.IssuedAt = k.ExpiresAt.Add(time.Second) },
		"empty cmd keys":      func(k *ServerKeyset) { k.CmdSigningKeys = map[string][]byte{} },
		"nil auth keys":       func(k *ServerKeyset) { k.BridgeAuthKeys = nil },
		"short cmd key":       func(k *ServerKeyset) { k.CmdSigningKeys["short"] = make([]byte, 31) },
		"long auth key":       func(k *ServerKeyset) { k.BridgeAuthKeys["long"] = make([]byte, 33) },
		"empty kid":           func(k *ServerKeyset) { pk, _ := mustKey(t); k.CmdSigningKeys[""] = pk },
		"kid with space":      func(k *ServerKeyset) { pk, _ := mustKey(t); k.CmdSigningKeys["cmd 2"] = pk },
		"zero version":        func(k *ServerKeyset) { k.Version = 0 },
		"zero expiry":         func(k *ServerKeyset) { k.ExpiresAt = time.Time{} },
		"zero ttl":            func(k *ServerKeyset) { k.ExpiresAt = k.IssuedAt },
		"ttl over max":        func(k *ServerKeyset) { k.ExpiresAt = k.IssuedAt.Add(MaxKeysetTTL + time.Second) },
		"case-variant kid in one map": func(k *ServerKeyset) {
			pk, _ := mustKey(t)
			k.CmdSigningKeys["CMD-2026-12"] = pk
		},
		"case-variant kid across maps": func(k *ServerKeyset) {
			pk, _ := mustKey(t)
			k.BridgeAuthKeys["Cmd-2026-12"] = pk
		},
		"key reused within role": func(k *ServerKeyset) {
			k.CmdSigningKeys["cmd-dup"] = k.CmdSigningKeys["cmd-2026-12"]
		},
		"root key reused as server key": func(k *ServerKeyset) {
			k.BridgeAuthKeys["auth-root"] = rootPK
		},
		"kid in both maps": func(k *ServerKeyset) {
			for kid, v := range k.CmdSigningKeys {
				k.BridgeAuthKeys[kid] = v
			}
		},
		"key reused across roles": func(k *ServerKeyset) {
			for _, v := range k.CmdSigningKeys {
				k.BridgeAuthKeys["auth-dup"] = v
			}
		},
	}
	for name, mutate := range mutations {
		ks := testKeyset(t, now)
		mutate(&ks)
		if _, err := SignKeyset(rootSK, ks); err == nil {
			t.Errorf("%s: SignKeyset accepted invalid keyset", name)
		}
		payload, err := json.Marshal(ks)
		if err != nil {
			t.Fatal(err)
		}
		env := rawEnvelope(rootSK, DSTServerKeyset, KeyID(rootPK), payload)
		if _, err := VerifyKeyset(roots, env, 0, now); err == nil {
			t.Errorf("%s: VerifyKeyset accepted invalid keyset", name)
		}
	}
}

func TestKeysetRejectsWeakServerKeys(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	rootPK, rootSK := mustKey(t)
	for name, weak := range weakPublicKeys(t) {
		for _, role := range []string{"cmd", "auth"} {
			ks := testKeyset(t, now)
			if role == "cmd" {
				ks.CmdSigningKeys["weak"] = weak
			} else {
				ks.BridgeAuthKeys["weak"] = weak
			}
			if _, err := SignKeyset(rootSK, ks); !errors.Is(err, ErrInvalidKeyset) {
				t.Errorf("%s/%s: SignKeyset err=%v", role, name, err)
			}
			payload, _ := json.Marshal(ks)
			env := rawEnvelope(rootSK, DSTServerKeyset, KeyID(rootPK), payload)
			if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK}, env, 0, now); !errors.Is(err, ErrInvalidKeyset) {
				t.Errorf("%s/%s: VerifyKeyset err=%v", role, name, err)
			}
		}
		if _, err := VerifyKeyset([]ed25519.PublicKey{ed25519.PublicKey(weak)}, &SignedEnvelope{KID: "k"}, 0, now); !errors.Is(err, ErrInvalidKeyset) {
			t.Errorf("weak root %s: err=%v", name, err)
		}
	}
}

func TestKeysetRejectsBackupRootReuse(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	activePK, activeSK := mustKey(t)
	backupPK, _ := mustKey(t)
	ks := testKeyset(t, now)
	ks.CmdSigningKeys["cmd-backup"] = backupPK
	// SignKeyset only knows its own root, so it signs; the verifier knows both roots and must refuse.
	env, err := SignKeyset(activeSK, ks)
	if err != nil {
		t.Fatalf("SignKeyset: %v", err)
	}
	if _, err := VerifyKeyset([]ed25519.PublicKey{activePK, backupPK}, env, 0, now); !errors.Is(err, ErrInvalidKeyset) {
		t.Fatalf("server key equal to backup root accepted: %v", err)
	}
}

func TestKeysetUnknownFieldRejected(t *testing.T) {
	now := time.Now()
	rootPK, rootSK := mustKey(t)
	ks := testKeyset(t, now)
	raw, _ := json.Marshal(ks)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["admin_override"] = true
	payload, _ := json.Marshal(m)
	env := rawEnvelope(rootSK, DSTServerKeyset, KeyID(rootPK), payload)
	if _, err := VerifyKeyset([]ed25519.PublicKey{rootPK}, env, 0, now); err == nil {
		t.Fatal("keyset with unknown field accepted")
	}
}

func TestKeyIDStable(t *testing.T) {
	pk, _ := mustKey(t)
	pk2, _ := mustKey(t)
	if KeyID(pk) != KeyID(pk) || KeyID(pk) == KeyID(pk2) || KeyID(pk) == "" {
		t.Fatal("KeyID not stable/unique")
	}
}

// ---------- AEAD field encryption ----------

func TestSealOpenRoundTripAndFormat(t *testing.T) {
	key := randKey32(t)
	pt := []byte("alice@example.com")
	ct, err := SealField(key, 0x0102, "users", "email_enc", "row-1", "global", pt)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != 1+2+24+len(pt)+16 {
		t.Fatalf("ciphertext length %d", len(ct))
	}
	if ct[0] != 0x01 || ct[1] != 0x01 || ct[2] != 0x02 {
		t.Fatalf("bad header % x", ct[:3])
	}
	if id, err := FieldKeyID(ct); err != nil || id != 0x0102 {
		t.Fatalf("FieldKeyID = %d, %v", id, err)
	}
	got, err := OpenField(key, 0x0102, "users", "email_enc", "row-1", "global", ct)
	if err != nil {
		t.Fatalf("OpenField: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("got %q", got)
	}
	ct2, _ := SealField(key, 0x0102, "users", "email_enc", "row-1", "global", pt)
	if bytes.Equal(ct[3:27], ct2[3:27]) {
		t.Fatal("nonce reused across seals")
	}
}

func TestSealOpenEmptyPlaintext(t *testing.T) {
	key := randKey32(t)
	ct, err := SealField(key, 1, "t", "c", "r", "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenField(key, 1, "t", "c", "r", "s", ct)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty plaintext: %q, %v", got, err)
	}
}

func TestOpenFieldContextSwapsRejected(t *testing.T) {
	key := randKey32(t)
	ct, err := SealField(key, 7, "channels", "share_token_enc", "row-A", "channel-A", []byte("tok"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][4]string{
		"cross-row":    {"channels", "share_token_enc", "row-B", "channel-A"},
		"cross-tenant": {"channels", "share_token_enc", "row-A", "channel-B"},
		"cross-column": {"channels", "other_enc", "row-A", "channel-A"},
		"cross-table":  {"users", "share_token_enc", "row-A", "channel-A"},
	}
	for name, c := range cases {
		if _, err := OpenField(key, 7, c[0], c[1], c[2], c[3], ct); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: err=%v, want ErrDecrypt", name, err)
		}
	}
}

func TestOpenFieldLengthPrefixCollisionRejected(t *testing.T) {
	key := randKey32(t)
	ct, err := SealField(key, 1, "a", "bc", "row", "scope", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenField(key, 1, "ab", "c", "row", "scope", ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf(`"a"+"bc" opened as "ab"+"c": err=%v`, err)
	}
	ct, _ = SealField(key, 1, "t", "c", "r1", "2", []byte("x"))
	if _, err := OpenField(key, 1, "t", "c", "r", "12", ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("rowPK/scope boundary shift accepted: %v", err)
	}
}

func TestOpenFieldTamperingRejected(t *testing.T) {
	key := randKey32(t)
	other := randKey32(t)
	ct, err := SealField(key, 9, "t", "c", "r", "s", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenField(other, 9, "t", "c", "r", "s", ct); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := OpenField(key, 10, "t", "c", "r", "s", ct); !errors.Is(err, ErrDecrypt) {
		t.Errorf("key id mismatch: err=%v, want ErrDecrypt", err)
	}
	for i := range ct {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 0x01
		if _, err := OpenField(key, 9, "t", "c", "r", "s", bad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flip at byte %d: err=%v, want ErrDecrypt", i, err)
		}
	}
	// Rewriting header key id to match a different expected id must still fail authentication.
	bad := append([]byte(nil), ct...)
	binary.BigEndian.PutUint16(bad[1:3], 10)
	if _, err := OpenField(key, 10, "t", "c", "r", "s", bad); !errors.Is(err, ErrDecrypt) {
		t.Errorf("header key id rewrite: %v", err)
	}
	for _, n := range []int{0, 1, 3, 27, 27 + 15} {
		if _, err := OpenField(key, 9, "t", "c", "r", "s", ct[:n]); !errors.Is(err, ErrDecrypt) {
			t.Errorf("truncated to %d: err=%v, want ErrDecrypt", n, err)
		}
	}
	if _, err := FieldKeyID(ct[:2]); err == nil {
		t.Error("FieldKeyID accepted truncated input")
	}
}

func TestSealFieldRejectsBadInputs(t *testing.T) {
	key := randKey32(t)
	if _, err := SealField([32]byte{}, 1, "t", "c", "r", "s", []byte("x")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("zero key on seal: err=%v, want ErrInvalidKey", err)
	}
	for i := range 4 {
		f := []string{"t", "c", "r", "s"}
		f[i] = ""
		if _, err := SealField(key, 1, f[0], f[1], f[2], f[3], []byte("x")); !errors.Is(err, ErrInvalidContext) {
			t.Errorf("empty context field %d: err=%v, want ErrInvalidContext", i, err)
		}
	}
	if _, err := SealField(key, 1, strings.Repeat("t", 65536), "c", "r", "s", []byte("x")); !errors.Is(err, ErrInvalidContext) {
		t.Errorf("oversized AAD component: err=%v, want ErrInvalidContext", err)
	}
	// A genuinely valid ciphertext must be refused because the key is zero, not because of its format.
	ct, err := SealField(key, 1, "t", "c", "r", "s", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenField([32]byte{}, 1, "t", "c", "r", "s", ct); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("zero key on open: err=%v, want ErrInvalidKey", err)
	}
}

// ---------- blind index / pairing code ----------

func TestBlindIndex(t *testing.T) {
	key := randKey32(t)
	a := BlindIndex(key, "alice@example.com")
	if len(a) != sha256.Size || !bytes.Equal(a, BlindIndex(key, "alice@example.com")) {
		t.Fatal("blind index not deterministic 32 bytes")
	}
	if bytes.Equal(a, BlindIndex(randKey32(t), "alice@example.com")) {
		t.Fatal("blind index independent of key")
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("alice@example.com"))
	if !bytes.Equal(a, mac.Sum(nil)) {
		t.Fatal("blind index is not HMAC-SHA256(key, input)")
	}
}

func TestNormalizeEmailBlindIndex(t *testing.T) {
	cases := map[string]string{
		"Alice@Example.COM":    "alice@example.com",
		"  bob@example.com \n": "bob@example.com",
		"Ａlice@example.com":    "alice@example.com", // fullwidth A
		"ﬁle@example.com":      "file@example.com",  // fi ligature
	}
	for in, want := range cases {
		got := NormalizeEmailBlindIndex(in)
		if got != want {
			t.Errorf("NormalizeEmailBlindIndex(%q) = %q, want %q", in, got, want)
		}
		if NormalizeEmailBlindIndex(got) != got {
			t.Errorf("normalization not idempotent for %q", in)
		}
	}
	key := randKey32(t)
	if !bytes.Equal(BlindIndex(key, NormalizeEmailBlindIndex("ALICE@example.com")), BlindIndex(key, NormalizeEmailBlindIndex("alice@EXAMPLE.com"))) {
		t.Fatal("case variants of email produce different blind indexes")
	}
}

func TestHMACPairingCode(t *testing.T) {
	pepper := randKey32(t)
	ref := HMACPairingCode(pepper, "ABCD-EFGH")
	for _, v := range []string{"abcd-efgh", "ABCDEFGH", "ab cd ef gh", " abcd\t-efgh "} {
		if !bytes.Equal(ref, HMACPairingCode(pepper, v)) {
			t.Errorf("variant %q produced a different HMAC", v)
		}
	}
	// Crockford decoding aliases: I/L -> 1, O -> 0.
	if !bytes.Equal(HMACPairingCode(pepper, "1110-0000"), HMACPairingCode(pepper, "il1o-OoO0")) {
		t.Error("Crockford aliases not normalized")
	}
	if bytes.Equal(ref, HMACPairingCode(randKey32(t), "ABCD-EFGH")) {
		t.Error("pairing HMAC independent of pepper")
	}
	if bytes.Equal(ref, HMACPairingCode(pepper, "ABCD-EFGJ")) {
		t.Error("different codes collide")
	}
	if NormalizePairingCode("ab-cd ef") != "ABCDEF" {
		t.Errorf("NormalizePairingCode = %q", NormalizePairingCode("ab-cd ef"))
	}
}

// ---------- HKDF ----------

func TestDeriveSubkeyDistinctAndMatchesRFC5869(t *testing.T) {
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]string{}
	for _, d := range []string{DomainVID, DomainCSRF, DomainGrant, DomainExperiments, DomainIPHash} {
		k, err := DeriveSubkey(master, d)
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if prev, dup := seen[k]; dup {
			t.Fatalf("domains %s and %s share a subkey", prev, d)
		}
		seen[k] = d
		again, _ := DeriveSubkey(master, d)
		if again != k {
			t.Fatalf("%s: not deterministic", d)
		}
		want, err := stdhkdf.Key(sha256.New, master, nil, d, 32)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k[:], want) {
			t.Fatalf("%s: does not match stdlib HKDF-SHA256", d)
		}
	}
	if DomainVID != "op-vid" || DomainCSRF != "op-csrf" || DomainGrant != "op-grant" || DomainExperiments != "op-exp" || DomainIPHash != "op-iph" {
		t.Fatal("domain constants changed")
	}
}

func TestDeriveSubkeyRejects(t *testing.T) {
	if _, err := DeriveSubkey(make([]byte, 31), DomainVID); err == nil {
		t.Error("31-byte master accepted")
	}
	master := bytes.Repeat([]byte{7}, 32)
	for _, d := range []string{"", "op-unknown", "op-vid "} {
		if _, err := DeriveSubkey(master, d); err == nil {
			t.Errorf("domain %q accepted", d)
		}
	}
}

// ---------- A/B bucketing (Review Focus #5) ----------

func TestAssignBucketFormula(t *testing.T) {
	key := randKey32(t)
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("exp-1\x00subject-1"))
	sum := mac.Sum(nil)
	want := uint16(binary.BigEndian.Uint64(sum[:8]) % BucketCount)
	if got := AssignBucket(key, "exp-1", "subject-1"); got != want {
		t.Fatalf("AssignBucket = %d, want %d", got, want)
	}
}

func TestAssignBucketRangeAndDeterminism(t *testing.T) {
	key := randKey32(t)
	for i := range 20000 {
		s := fmt.Sprintf("s-%d", i)
		b := AssignBucket(key, "exp", s)
		if b >= BucketCount {
			t.Fatalf("bucket %d out of range", b)
		}
		if AssignBucket(key, "exp", s) != b {
			t.Fatal("bucket not deterministic")
		}
	}
}

func TestAssignBucketSeparatorPreventsConcatenationCollision(t *testing.T) {
	key := [32]byte{1}
	collisions := 0
	for i := range 200 {
		e := fmt.Sprintf("exp%d", i)
		if AssignBucket(key, e+"a", "bc") == AssignBucket(key, e, "abc") {
			collisions++
		}
	}
	if collisions > 2 {
		t.Fatalf("%d/200 concatenation collisions: separator missing", collisions)
	}
}

func TestAssignBucketUniform(t *testing.T) {
	key := randKey32(t)
	const n = 200000
	low := 0
	for i := range n {
		if AssignBucket(key, "uniformity", fmt.Sprintf("subject-%d", i)) < BucketCount/2 {
			low++
		}
	}
	share := float64(low) / n
	if share < 0.49 || share > 0.51 {
		t.Fatalf("lower half share %.4f: bucketing is biased", share)
	}
}

func experiment(variants ...VariantWeight) ExperimentDef {
	return ExperimentDef{Key: "exp-checkout", Enabled: true, Variants: variants}
}

func TestEvaluateVariantStickyAndProportional(t *testing.T) {
	key := randKey32(t)
	exp := experiment(VariantWeight{"a", 3000}, VariantWeight{"b", 2000})
	counts := map[string]int{}
	const n = 50000
	for i := range n {
		s := fmt.Sprintf("viewer-%d", i)
		v := EvaluateVariant(key, exp, s, nil)
		if EvaluateVariant(key, exp, s, nil) != v {
			t.Fatal("variant not sticky")
		}
		counts[v]++
	}
	for name, want := range map[string]float64{"a": 0.30, "b": 0.20, Control: 0.50} {
		got := float64(counts[name]) / n
		if got < want-0.015 || got > want+0.015 {
			t.Errorf("variant %s share %.4f, want ~%.2f", name, got, want)
		}
	}
	if len(counts) != 3 {
		t.Errorf("unexpected variants: %v", counts)
	}
}

func TestEvaluateVariantOrthogonal(t *testing.T) {
	key := randKey32(t)
	e1 := ExperimentDef{Key: "exp-one", Enabled: true, Variants: []VariantWeight{{"on", 5000}}}
	e2 := ExperimentDef{Key: "exp-two", Enabled: true, Variants: []VariantWeight{{"on", 5000}}}
	joint := map[[2]string]int{}
	const n = 40000
	for i := range n {
		s := fmt.Sprintf("subject-%d", i)
		joint[[2]string{EvaluateVariant(key, e1, s, nil), EvaluateVariant(key, e2, s, nil)}]++
	}
	for cell, c := range joint {
		share := float64(c) / n
		if share < 0.23 || share > 0.27 {
			t.Errorf("joint cell %v share %.4f, want ~0.25 (experiments correlated)", cell, share)
		}
	}
	if len(joint) != 4 {
		t.Errorf("joint distribution cells: %v", joint)
	}
}

func TestEvaluateVariantOverride(t *testing.T) {
	key := randKey32(t)
	exp := experiment(VariantWeight{"a", 0}, VariantWeight{"b", 10000})
	ptr := func(s string) *string { return &s }

	if got := EvaluateVariant(key, exp, "s-1", nil); got != "b" {
		t.Fatalf("baseline = %q, want b", got)
	}
	if got := EvaluateVariant(key, exp, "s-1", ptr("a")); got != "a" {
		t.Fatalf("override a = %q", got)
	}
	if got := EvaluateVariant(key, exp, "s-1", ptr(Control)); got != Control {
		t.Fatalf("override control = %q", got)
	}
	for _, o := range []string{"", "unknown", "A", " a"} {
		if got := EvaluateVariant(key, exp, "s-1", ptr(o)); got != "b" {
			t.Errorf("invalid override %q = %q, want bucket result b", o, got)
		}
	}
	if got := EvaluateVariant(key, exp, "", ptr("a")); got != "a" {
		t.Errorf("override without subject = %q", got)
	}
}

func TestEvaluateVariantSafeFallbacks(t *testing.T) {
	key := randKey32(t)
	over := "a"
	cases := map[string]ExperimentDef{
		"disabled":        {Key: "e", Enabled: false, Variants: []VariantWeight{{"a", 10000}}},
		"empty key":       {Key: "", Enabled: true, Variants: []VariantWeight{{"a", 10000}}},
		"nul in key":      {Key: "e\x00x", Enabled: true, Variants: []VariantWeight{{"a", 10000}}},
		"no variants":     {Key: "e", Enabled: true},
		"weights overrun": {Key: "e", Enabled: true, Variants: []VariantWeight{{"a", 6000}, {"b", 5000}}},
		"uint16 overflow": {Key: "e", Enabled: true, Variants: []VariantWeight{{"a", 65535}, {"b", 65535}}},
		"duplicate name":  {Key: "e", Enabled: true, Variants: []VariantWeight{{"a", 100}, {"a", 100}}},
		"empty name":      {Key: "e", Enabled: true, Variants: []VariantWeight{{"", 100}}},
		"control name":    {Key: "e", Enabled: true, Variants: []VariantWeight{{Control, 100}, {"a", 100}}},
	}
	for name, exp := range cases {
		for i := range 50 {
			s := fmt.Sprintf("s-%d", i)
			if got := EvaluateVariant(key, exp, s, nil); got != Control {
				t.Fatalf("%s: got %q, want control", name, got)
			}
			if got := EvaluateVariant(key, exp, s, &over); got != Control {
				t.Fatalf("%s with override: got %q, want control", name, got)
			}
		}
		if err := exp.Validate(); name != "disabled" && err == nil {
			t.Errorf("%s: Validate accepted malformed experiment", name)
		}
	}
}

func TestEvaluateVariantBoundaries(t *testing.T) {
	key := randKey32(t)
	full := experiment(VariantWeight{"a", 4000}, VariantWeight{"b", 6000})
	zero := experiment(VariantWeight{"a", 0})
	for i := range 2000 {
		s := fmt.Sprintf("s-%d", i)
		if EvaluateVariant(key, full, s, nil) == Control {
			t.Fatal("weights summing to 10000 still produced control")
		}
		if EvaluateVariant(key, zero, s, nil) != Control {
			t.Fatal("zero weights produced a non-control variant")
		}
	}
	if got := EvaluateVariant(key, full, "", nil); got != Control {
		t.Fatalf("empty subject = %q, want control", got)
	}
}
