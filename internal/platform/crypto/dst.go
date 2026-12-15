// Package crypto holds the OnlyPrints v2 cryptographic core: domain-separated
// Ed25519 envelopes, platform_root keysets, field-level AEAD, HKDF subkeys,
// blind indexes and deterministic experiment bucketing.
package crypto

import (
	"encoding/binary"
	"fmt"
	"math"
)

// DST is a domain separation tag prepended to every signed message.
type DST string

const (
	DSTServerKeyset     DST = "OnlyPrints-v2/server-keyset"
	DSTBridgeAuthClient DST = "OnlyPrints-v2/bridge-auth/client"
	DSTBridgeAuthServer DST = "OnlyPrints-v2/bridge-auth/server"
	DSTPairConfirm      DST = "OnlyPrints-v2/pair-confirm"
	DSTCommand          DST = "OnlyPrints-v2/command"
	DSTCommandResult    DST = "OnlyPrints-v2/command-result"
	DSTReleaseManifest  DST = "OnlyPrints-v2/release-manifest"
)

// Valid reports whether d is one of the registered tags.
func (d DST) Valid() bool {
	switch d {
	case DSTServerKeyset, DSTBridgeAuthClient, DSTBridgeAuthServer, DSTPairConfirm,
		DSTCommand, DSTCommandResult, DSTReleaseManifest:
		return true
	}
	return false
}

// DomainMessage returns DST || 0x00 || payload, the exact byte string that is signed.
func DomainMessage(dst DST, payload []byte) []byte {
	out := make([]byte, 0, len(dst)+1+len(payload))
	out = append(out, dst...)
	out = append(out, 0x00)
	return append(out, payload...)
}

// LengthPrefixed encodes each part as u16_be(len(part)) || part.
func LengthPrefixed(parts ...[]byte) ([]byte, error) {
	n := 0
	for i, p := range parts {
		if len(p) > math.MaxUint16 {
			return nil, fmt.Errorf("crypto: length-prefixed part %d is %d bytes, max %d", i, len(p), math.MaxUint16)
		}
		n += 2 + len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = binary.BigEndian.AppendUint16(out, uint16(len(p)))
		out = append(out, p...)
	}
	return out, nil
}
