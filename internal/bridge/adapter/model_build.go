package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/protocol/model3d"
)

// BuildPrintModel applies an optional filament RGB override and compresses m into
// a verified OP3D v1 gzip payload ready to stream over bridgev1.
func BuildPrintModel(m *model3d.Mesh, overrideRGB string) (*PrintModel, error) {
	if m == nil {
		return nil, model3d.ErrEmpty
	}
	clone := *m
	if !clone.HasColor && overrideRGB != "" {
		if rgb, ok := ParseHexRGB(overrideRGB); ok {
			clone.FilamentRGB = rgb
			clone.HasColor = true
		}
	}
	gz, err := model3d.EncodeGzip(&clone)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(gz)
	kind := clone.SourceKind
	if kind == "" {
		kind = "mesh"
	}
	return &PrintModel{
		SHA256:      hex.EncodeToString(sum[:]),
		OP3DBytes:   gz,
		FilamentRGB: model3d.ColorHex(clone.FilamentRGB, clone.HasColor),
		SourceKind:  kind,
	}, nil
}

// ParseHexRGB parses "#RRGGBB", "RRGGBB", or "#RRGGBBAA" into [3]byte.
func ParseHexRGB(s string) ([3]byte, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "#"))
	if len(s) == 8 {
		s = s[:6]
	}
	if len(s) != 6 {
		return [3]byte{}, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 3 {
		return [3]byte{}, false
	}
	return [3]byte{b[0], b[1], b[2]}, true
}
