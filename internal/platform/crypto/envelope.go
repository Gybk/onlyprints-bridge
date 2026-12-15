package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
)

// MaxEnvelopePayloadSize bounds signed payloads; keysets and commands are far smaller.
const MaxEnvelopePayloadSize = 64 << 10

const (
	// MaxKIDLen bounds key identifiers (visible ASCII, no spaces).
	MaxKIDLen    = 64
	maxJSONDepth = 64
)

var (
	maxPayloadB64Len = base64.RawURLEncoding.EncodedLen(MaxEnvelopePayloadSize)
	sigB64Len        = base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize)
	// maxEnvelopeJSONLen bounds the whole wire envelope before any decoding.
	maxEnvelopeJSONLen = maxPayloadB64Len + sigB64Len + MaxKIDLen + 256
)

var (
	// ErrInvalidEnvelope reports a structurally unusable envelope or key.
	ErrInvalidEnvelope = errors.New("crypto: invalid envelope")
	// ErrBadSignature reports an Ed25519 verification failure.
	ErrBadSignature = errors.New("crypto: signature verification failed")
	// ErrMalformedPayload reports a correctly signed payload that is not strict JSON for the target type.
	ErrMalformedPayload = errors.New("crypto: malformed signed payload")
)

var b64 = base64.RawURLEncoding.Strict()

// SignedEnvelope carries opaque JSON bytes with a detached Ed25519 signature
// over DST || 0x00 || RawPayload. On the wire both RawPayload and Sig are
// base64url (no padding) so intermediaries cannot re-encode the signed bytes.
type SignedEnvelope struct {
	KID        string
	RawPayload json.RawMessage
	Sig        []byte
}

type envelopeWire struct {
	KID     string `json:"kid"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// MarshalJSON implements json.Marshaler.
func (e SignedEnvelope) MarshalJSON() ([]byte, error) {
	return json.Marshal(envelopeWire{
		KID:     e.KID,
		Payload: b64.EncodeToString(e.RawPayload),
		Sig:     b64.EncodeToString(e.Sig),
	})
}

// UnmarshalJSON implements json.Unmarshaler. It bounds the input size and the
// base64url lengths and alphabet before decoding, and rejects unknown fields,
// duplicate keys and trailing data.
func (e *SignedEnvelope) UnmarshalJSON(data []byte) error {
	if len(data) > maxEnvelopeJSONLen {
		return fmt.Errorf("%w: envelope exceeds %d bytes", ErrInvalidEnvelope, maxEnvelopeJSONLen)
	}
	var w envelopeWire
	if err := DecodeStrict(data, &w); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if err := validateKID(w.KID); err != nil {
		return err
	}
	if len(w.Payload) == 0 || len(w.Payload) > maxPayloadB64Len || !isBase64URL(w.Payload) {
		return fmt.Errorf("%w: payload encoding", ErrInvalidEnvelope)
	}
	if len(w.Sig) != sigB64Len || !isBase64URL(w.Sig) {
		return fmt.Errorf("%w: signature encoding", ErrInvalidEnvelope)
	}
	payload, err := b64.DecodeString(w.Payload)
	if err != nil {
		return fmt.Errorf("%w: payload encoding", ErrInvalidEnvelope)
	}
	sig, err := b64.DecodeString(w.Sig)
	if err != nil {
		return fmt.Errorf("%w: signature encoding", ErrInvalidEnvelope)
	}
	*e = SignedEnvelope{KID: w.KID, RawPayload: payload, Sig: sig}
	return nil
}

// isBase64URL reports whether s uses only the unpadded base64url alphabet;
// the stdlib decoder silently skips CR/LF, so they are rejected here.
func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// SignEnvelope marshals v to JSON and signs the exact bytes under dst.
func SignEnvelope(sk ed25519.PrivateKey, dst DST, kid string, v any) (*SignedEnvelope, error) {
	if !dst.Valid() {
		return nil, fmt.Errorf("%w: unknown DST %q", ErrInvalidEnvelope, dst)
	}
	if len(sk) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key length %d", ErrInvalidEnvelope, len(sk))
	}
	if err := validateKID(kid); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal payload: %w", err)
	}
	if len(payload) > MaxEnvelopePayloadSize {
		return nil, fmt.Errorf("%w: payload %d bytes exceeds %d", ErrInvalidEnvelope, len(payload), MaxEnvelopePayloadSize)
	}
	return &SignedEnvelope{
		KID:        kid,
		RawPayload: payload,
		Sig:        ed25519.Sign(sk, DomainMessage(dst, payload)),
	}, nil
}

// VerifyAndDecode verifies the signature over the exact RawPayload bytes and
// only then decodes them as strict JSON (unknown fields, duplicate keys and
// trailing data are rejected).
func VerifyAndDecode[T any](pk ed25519.PublicKey, dst DST, env *SignedEnvelope) (T, error) {
	var zero T
	if err := verifyEnvelope(pk, dst, env); err != nil {
		return zero, err
	}
	var out T
	if err := DecodeStrict(env.RawPayload, &out); err != nil {
		return zero, fmt.Errorf("%w: %v", ErrMalformedPayload, err)
	}
	return out, nil
}

func verifyEnvelope(pk ed25519.PublicKey, dst DST, env *SignedEnvelope) error {
	if env == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	if !dst.Valid() {
		return fmt.Errorf("%w: unknown DST %q", ErrInvalidEnvelope, dst)
	}
	if err := ValidatePublicKey(pk); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
	}
	if err := validateKID(env.KID); err != nil {
		return err
	}
	switch {
	case len(env.Sig) != ed25519.SignatureSize:
		return fmt.Errorf("%w: signature length %d", ErrInvalidEnvelope, len(env.Sig))
	case len(env.RawPayload) == 0:
		return fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	case len(env.RawPayload) > MaxEnvelopePayloadSize:
		return fmt.Errorf("%w: payload %d bytes exceeds %d", ErrInvalidEnvelope, len(env.RawPayload), MaxEnvelopePayloadSize)
	}
	if !ed25519.Verify(pk, DomainMessage(dst, env.RawPayload), env.Sig) {
		return ErrBadSignature
	}
	return nil
}

// validateKID accepts 1..MaxKIDLen visible ASCII characters (0x21..0x7e).
func validateKID(kid string) error {
	if kid == "" || len(kid) > MaxKIDLen {
		return fmt.Errorf("%w: kid length %d", ErrInvalidEnvelope, len(kid))
	}
	for i := 0; i < len(kid); i++ {
		if kid[i] < 0x21 || kid[i] > 0x7e {
			return fmt.Errorf("%w: kid must be visible ASCII", ErrInvalidEnvelope)
		}
	}
	return nil
}

// DecodeStrict accepts exactly one JSON value without duplicate (case-folded)
// object keys, then decodes it with DisallowUnknownFields.
func DecodeStrict(data []byte, out any) error {
	if err := checkSingleValueNoDuplicates(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func checkSingleValueNoDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSON(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// walkJSON validates one value; depth is the number of enclosing containers,
// so at most maxJSONDepth containers may be nested.
func walkJSON(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", maxJSONDepth)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("non-string object key")
			}
			folded := foldKey(key)
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[folded] = struct{}{}
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	_, err = dec.Token()
	return err
}

// foldKey maps every rune to the smallest member of its simple case-folding
// orbit, so keys equal under strings.EqualFold (the rule encoding/json uses to
// match struct fields) collide.
func foldKey(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		out = append(out, m)
	}
	return string(out)
}
