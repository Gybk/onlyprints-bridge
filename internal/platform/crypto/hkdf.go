package crypto

import (
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// HKDF info labels; each purpose gets its own subkey of session_mac.
const (
	DomainVID         = "op-vid"
	DomainCSRF        = "op-csrf"
	DomainGrant       = "op-grant"
	DomainExperiments = "op-exp"
	DomainIPHash      = "op-iph"
)

// MinMasterKeySize is the minimum input keying material length for DeriveSubkey.
const MinMasterKeySize = 32

// DeriveSubkey derives a 32-byte subkey with HKDF-SHA256(master, salt=nil, info=domain).
// Only the registered Domain* labels are accepted.
func DeriveSubkey(master []byte, domain string) ([32]byte, error) {
	var out [32]byte
	if len(master) < MinMasterKeySize {
		return out, fmt.Errorf("crypto: master key is %d bytes, need at least %d", len(master), MinMasterKeySize)
	}
	switch domain {
	case DomainVID, DomainCSRF, DomainGrant, DomainExperiments, DomainIPHash:
	default:
		return out, fmt.Errorf("crypto: unknown HKDF domain %q", domain)
	}
	if _, err := io.ReadFull(hkdf.New(sha256.New, master, nil, []byte(domain)), out[:]); err != nil {
		return [32]byte{}, fmt.Errorf("crypto: hkdf: %w", err)
	}
	return out, nil
}
