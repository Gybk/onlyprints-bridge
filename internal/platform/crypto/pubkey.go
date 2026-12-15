package crypto

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
)

// ErrInvalidPublicKey reports an Ed25519 public key that is malformed, non-canonical or of small order.
var ErrInvalidPublicKey = errors.New("crypto: invalid Ed25519 public key")

// ValidatePublicKey accepts only canonical encodings of curve points that are
// not in the small-order (torsion) subgroup; this rejects the zero key, the
// identity and all eight small-order points.
func ValidatePublicKey(pk []byte) error {
	if len(pk) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: length %d", ErrInvalidPublicKey, len(pk))
	}
	p, err := new(edwards25519.Point).SetBytes(pk)
	if err != nil {
		return fmt.Errorf("%w: not a curve point", ErrInvalidPublicKey)
	}
	if !bytes.Equal(p.Bytes(), pk) {
		return fmt.Errorf("%w: non-canonical encoding", ErrInvalidPublicKey)
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return fmt.Errorf("%w: small-order point", ErrInvalidPublicKey)
	}
	return nil
}
