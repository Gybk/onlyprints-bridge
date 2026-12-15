package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/text/unicode/norm"
)

const (
	fieldVersion   byte = 0x01
	fieldHeaderLen      = 1 + 2 + chacha20poly1305.NonceSizeX
	fieldMinLen         = fieldHeaderLen + chacha20poly1305.Overhead
)

var (
	// ErrDecrypt is the single opaque OpenField error for any ciphertext problem.
	ErrDecrypt = errors.New("crypto: field decryption failed")
	// ErrInvalidKey reports an unusable (all-zero) field key.
	ErrInvalidKey = errors.New("crypto: invalid field key")
	// ErrInvalidContext reports a missing or oversized table, column, row_pk or scope_id.
	ErrInvalidContext = errors.New("crypto: invalid field context")
	// ErrMalformedCiphertext reports a ciphertext with a bad length or version.
	ErrMalformedCiphertext = errors.New("crypto: malformed field ciphertext")
)

// SealField encrypts plaintext with XChaCha20-Poly1305 bound to its storage
// location. Output: ver(0x01) || key_id(2 BE) || nonce(24) || ciphertext || tag(16).
func SealField(key [32]byte, keyID uint16, table, column, rowPK, scopeID string, plaintext []byte) ([]byte, error) {
	aead, aad, err := fieldCipher(key, keyID, table, column, rowPK, scopeID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, fieldHeaderLen, fieldHeaderLen+len(plaintext)+chacha20poly1305.Overhead)
	out[0] = fieldVersion
	binary.BigEndian.PutUint16(out[1:3], keyID)
	nonce := out[3:fieldHeaderLen]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce generation: %w", err)
	}
	return aead.Seal(out, nonce, plaintext, aad), nil
}

// OpenField authenticates and decrypts a SealField ciphertext for the same
// location. Caller errors (zero key, missing context) are reported as
// ErrInvalidKey / ErrInvalidContext; every ciphertext problem (length,
// version, key id, authentication) is the single opaque ErrDecrypt.
func OpenField(key [32]byte, keyID uint16, table, column, rowPK, scopeID string, ciphertext []byte) ([]byte, error) {
	aead, aad, err := fieldCipher(key, keyID, table, column, rowPK, scopeID)
	if err != nil {
		return nil, err
	}
	if gotID, err := FieldKeyID(ciphertext); err != nil || gotID != keyID {
		return nil, ErrDecrypt
	}
	pt, err := aead.Open(nil, ciphertext[3:fieldHeaderLen], ciphertext[fieldHeaderLen:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// FieldKeyID returns the key id from a ciphertext header so callers can pick a key during rotation.
func FieldKeyID(ciphertext []byte) (uint16, error) {
	if len(ciphertext) < fieldMinLen {
		return 0, ErrMalformedCiphertext
	}
	if ciphertext[0] != fieldVersion {
		return 0, ErrMalformedCiphertext
	}
	return binary.BigEndian.Uint16(ciphertext[1:3]), nil
}

func fieldCipher(key [32]byte, keyID uint16, table, column, rowPK, scopeID string) (aeadCipher, []byte, error) {
	if key == ([32]byte{}) {
		return nil, nil, ErrInvalidKey
	}
	if table == "" || column == "" || rowPK == "" || scopeID == "" {
		return nil, nil, ErrInvalidContext
	}
	ctx, err := LengthPrefixed([]byte(table), []byte(column), []byte(rowPK), []byte(scopeID))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidContext, err)
	}
	aad := make([]byte, 0, 3+len(ctx))
	aad = append(aad, fieldVersion)
	aad = binary.BigEndian.AppendUint16(aad, keyID)
	aad = append(aad, ctx...)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, nil, err
	}
	return aead, aad, nil
}

type aeadCipher interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

// BlindIndex returns HMAC-SHA256(key, normalized) for equality lookups on encrypted columns.
func BlindIndex(key [32]byte, normalized string) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(normalized))
	return mac.Sum(nil)
}

// NormalizeEmailBlindIndex canonicalizes an email for BlindIndex: trim, NFKC, lower-case.
func NormalizeEmailBlindIndex(email string) string {
	s := norm.NFKC.String(strings.TrimSpace(email))
	return norm.NFKC.String(strings.ToLower(s))
}

// NormalizePairingCode canonicalizes a Crockford Base32 code: drops '-' and
// whitespace, upper-cases, and maps the decoding aliases I/L -> 1 and O -> 0.
func NormalizePairingCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for _, r := range code {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		switch r = unicode.ToUpper(r); r {
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// HMACPairingCode returns HMAC-SHA256(pepper, NormalizePairingCode(code)); raw codes are never stored.
func HMACPairingCode(pepper [32]byte, code string) []byte {
	mac := hmac.New(sha256.New, pepper[:])
	mac.Write([]byte(NormalizePairingCode(code)))
	return mac.Sum(nil)
}
