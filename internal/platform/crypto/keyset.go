package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// MaxKeysetTTL caps the validity window of a server keyset.
const MaxKeysetTTL = 180 * 24 * time.Hour

// ErrInvalidKeyset reports a keyset that fails signature, freshness or shape checks.
var ErrInvalidKeyset = errors.New("crypto: invalid server keyset")

// ServerKeyset is certified offline by a platform_root key and lists the
// server public keys trusted by Bridges, indexed by kid.
type ServerKeyset struct {
	Version        uint64            `json:"version"`
	IssuedAt       time.Time         `json:"issued_at"`
	ExpiresAt      time.Time         `json:"expires_at"`
	CmdSigningKeys map[string][]byte `json:"cmd_signing_keys"`
	BridgeAuthKeys map[string][]byte `json:"bridge_auth_keys"`
}

// KeyID derives a stable identifier for a public key: "ed25519:" + hex(SHA-256(pk)[:8]).
func KeyID(pk ed25519.PublicKey) string {
	sum := sha256.Sum256(pk)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// SignKeyset validates ks and signs it under DSTServerKeyset with the root key.
// It refuses any keyset that VerifyKeyset would reject for shape reasons.
func SignKeyset(rootSK ed25519.PrivateKey, ks ServerKeyset) (*SignedEnvelope, error) {
	if len(rootSK) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: root private key length %d", ErrInvalidKeyset, len(rootSK))
	}
	rootPK, ok := rootSK.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: unexpected root public key type", ErrInvalidKeyset)
	}
	if err := ValidatePublicKey(rootPK); err != nil {
		return nil, fmt.Errorf("%w: root: %w", ErrInvalidKeyset, err)
	}
	ks.IssuedAt = ks.IssuedAt.UTC()
	ks.ExpiresAt = ks.ExpiresAt.UTC()
	if err := ks.validate([]ed25519.PublicKey{rootPK}); err != nil {
		return nil, err
	}
	return SignEnvelope(rootSK, DSTServerKeyset, KeyID(rootPK), ks)
}

// VerifyKeyset accepts env only if it is signed by one of rootPKs (selected by
// kid), is strictly newer than minVersion, satisfies IssuedAt <= now < ExpiresAt,
// and is well formed. Callers on devices without a reliable clock should pass a
// server-time-corrected now.
func VerifyKeyset(rootPKs []ed25519.PublicKey, env *SignedEnvelope, minVersion uint64, now time.Time) (*ServerKeyset, error) {
	if len(rootPKs) == 0 {
		return nil, fmt.Errorf("%w: no trusted roots", ErrInvalidKeyset)
	}
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidKeyset)
	}
	var root ed25519.PublicKey
	for _, pk := range rootPKs {
		if err := ValidatePublicKey(pk); err != nil {
			return nil, fmt.Errorf("%w: root: %w", ErrInvalidKeyset, err)
		}
		if KeyID(pk) == env.KID {
			root = pk
		}
	}
	if root == nil {
		return nil, fmt.Errorf("%w: unknown root kid", ErrInvalidKeyset)
	}
	ks, err := VerifyAndDecode[ServerKeyset](root, DSTServerKeyset, env)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeyset, err)
	}
	if err := ks.validate(rootPKs); err != nil {
		return nil, err
	}
	if ks.Version <= minVersion {
		return nil, fmt.Errorf("%w: version %d not newer than %d", ErrInvalidKeyset, ks.Version, minVersion)
	}
	if now.Before(ks.IssuedAt) {
		return nil, fmt.Errorf("%w: issued in the future (%s)", ErrInvalidKeyset, ks.IssuedAt.Format(time.RFC3339))
	}
	if !now.Before(ks.ExpiresAt) {
		return nil, fmt.Errorf("%w: expired at %s", ErrInvalidKeyset, ks.ExpiresAt.Format(time.RFC3339))
	}
	return &ks, nil
}

// validate checks the time window, key encodings, case-insensitive kid
// uniqueness across both roles, and that no server key reuses another role's
// key or any trusted root key.
func (ks ServerKeyset) validate(roots []ed25519.PublicKey) error {
	switch {
	case ks.Version == 0:
		return fmt.Errorf("%w: version must be positive", ErrInvalidKeyset)
	case ks.IssuedAt.IsZero() || ks.ExpiresAt.IsZero():
		return fmt.Errorf("%w: issued_at and expires_at are required", ErrInvalidKeyset)
	case !ks.ExpiresAt.After(ks.IssuedAt):
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrInvalidKeyset)
	case ks.ExpiresAt.Sub(ks.IssuedAt) > MaxKeysetTTL:
		return fmt.Errorf("%w: validity exceeds %s", ErrInvalidKeyset, MaxKeysetTTL)
	case len(ks.CmdSigningKeys) == 0:
		return fmt.Errorf("%w: cmd_signing_keys is empty", ErrInvalidKeyset)
	case len(ks.BridgeAuthKeys) == 0:
		return fmt.Errorf("%w: bridge_auth_keys is empty", ErrInvalidKeyset)
	}

	foldedKIDs := make(map[string]struct{}, len(ks.CmdSigningKeys)+len(ks.BridgeAuthKeys))
	seenKeys := make([][]byte, 0, len(roots)+len(ks.CmdSigningKeys)+len(ks.BridgeAuthKeys))
	for _, r := range roots {
		seenKeys = append(seenKeys, r)
	}
	for _, role := range []struct {
		name string
		keys map[string][]byte
	}{{"cmd_signing_keys", ks.CmdSigningKeys}, {"bridge_auth_keys", ks.BridgeAuthKeys}} {
		for kid, pk := range role.keys {
			if err := validateKID(kid); err != nil {
				return fmt.Errorf("%w: %s: %w", ErrInvalidKeyset, role.name, err)
			}
			folded := foldKey(kid)
			if _, dup := foldedKIDs[folded]; dup {
				return fmt.Errorf("%w: kid %q is not unique (case-insensitive, across roles)", ErrInvalidKeyset, kid)
			}
			foldedKIDs[folded] = struct{}{}
			if err := ValidatePublicKey(pk); err != nil {
				return fmt.Errorf("%w: %s[%q]: %w", ErrInvalidKeyset, role.name, kid, err)
			}
			for _, other := range seenKeys {
				if bytes.Equal(pk, other) {
					return fmt.Errorf("%w: %s[%q] reuses a root or another server key", ErrInvalidKeyset, role.name, kid)
				}
			}
			seenKeys = append(seenKeys, pk)
		}
	}
	return nil
}
