// Package model3d defines the compact OP3D binary mesh format and safe parsers
// for 3MF, G-code, and STL print geometries.
package model3d

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// Magic identifies an OP3D v1 payload.
	Magic = "OP3D"
	// Version is the supported OP3D format version.
	Version uint8 = 1

	// HeaderBytes is the fixed binary header size of OP3D v1.
	HeaderBytes = 44

	// Flags bitmask.
	FlagSourceGCode uint8 = 1 << 0
	FlagHasColor    uint8 = 1 << 1

	// Wire & storage safety bounds.
	MaxGzipBytes = 512 << 10
	MaxRawBytes  = 2 << 20
	MaxVertices  = 65535
	MaxTriangles = 45000
)

var (
	ErrInvalid  = errors.New("model3d: invalid model payload")
	ErrTooLarge = errors.New("model3d: model exceeds size limit")
	ErrEmpty    = errors.New("model3d: no geometry found")
)

// Vec3 represents a 3D point in millimeters (Z is vertical print height).
type Vec3 struct {
	X, Y, Z float32
}

// Mesh holds an indexed triangle mesh in print space (Z-up).
type Mesh struct {
	Vertices    []Vec3
	Triangles   [][3]uint32
	FilamentRGB [3]byte
	HasColor    bool
	SourceKind  string // "mesh" or "gcode"
}

// Meta summarizes validated metadata decoded from a compressed OP3D payload.
type Meta struct {
	VertexCount   int
	TriangleCount int
	FilamentRGB   string // "#RRGGBB" or ""
	SourceKind    string // "mesh" or "gcode"
	RawBytes      int
}

// Hash returns the SHA-256 digest of gz.
func Hash(gz []byte) [32]byte {
	return sha256.Sum256(gz)
}

// CloneColorHex formats [3]byte as "#rrggbb" when hasColor is true.
func ColorHex(rgb [3]byte, hasColor bool) string {
	if !hasColor {
		return ""
	}
	return fmt.Sprintf("#%02x%02x%02x", rgb[0], rgb[1], rgb[2])
}

func validMesh(m *Mesh) error {
	if m == nil || len(m.Vertices) < 3 || len(m.Triangles) == 0 {
		return ErrEmpty
	}
	for _, v := range m.Vertices {
		if !finite32(v.X) || !finite32(v.Y) || !finite32(v.Z) {
			return fmt.Errorf("%w: non-finite vertex coordinate", ErrInvalid)
		}
	}
	nv := uint32(len(m.Vertices))
	for _, t := range m.Triangles {
		if t[0] >= nv || t[1] >= nv || t[2] >= nv {
			return fmt.Errorf("%w: triangle vertex index out of bounds", ErrInvalid)
		}
	}
	return nil
}

func finite32(f float32) bool {
	return !math.IsNaN(float64(f)) && !math.IsInf(float64(f), 0)
}

// EncodeGzip normalizes/decimates m if needed and encodes it into a gzipped OP3D payload <= MaxGzipBytes.
func EncodeGzip(m *Mesh) ([]byte, error) {
	if err := validMesh(m); err != nil {
		return nil, err
	}
	maxV := MaxVertices
	maxT := MaxTriangles
	cur := Decimate(m, maxV, maxT)
	if len(cur.Vertices) < 3 || len(cur.Triangles) == 0 {
		return nil, ErrEmpty
	}
	for attempt := 0; attempt < 6; attempt++ {
		raw, err := encodeRaw(cur)
		if err != nil {
			return nil, err
		}
		if len(raw) <= MaxRawBytes {
			var buf bytes.Buffer
			zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if err != nil {
				return nil, err
			}
			if _, err := zw.Write(raw); err != nil {
				return nil, err
			}
			if err := zw.Close(); err != nil {
				return nil, err
			}
			gz := buf.Bytes()
			if len(gz) <= MaxGzipBytes {
				return gz, nil
			}
		}
		maxT = max(500, len(cur.Triangles)*2/3)
		maxV = max(500, len(cur.Vertices)*2/3)
		cur = Decimate(cur, maxV, maxT)
		if len(cur.Vertices) < 3 || len(cur.Triangles) == 0 {
			break
		}
	}
	return nil, ErrTooLarge
}

func encodeRaw(m *Mesh) ([]byte, error) {
	if len(m.Vertices) < 3 || len(m.Vertices) > MaxVertices || len(m.Triangles) == 0 || len(m.Triangles) > MaxTriangles {
		return nil, ErrInvalid
	}
	minV := m.Vertices[0]
	maxV := m.Vertices[0]
	for _, v := range m.Vertices[1:] {
		if v.X < minV.X {
			minV.X = v.X
		}
		if v.Y < minV.Y {
			minV.Y = v.Y
		}
		if v.Z < minV.Z {
			minV.Z = v.Z
		}
		if v.X > maxV.X {
			maxV.X = v.X
		}
		if v.Y > maxV.Y {
			maxV.Y = v.Y
		}
		if v.Z > maxV.Z {
			maxV.Z = v.Z
		}
	}

	rawSize := HeaderBytes + len(m.Vertices)*6 + len(m.Triangles)*6
	if rawSize > MaxRawBytes {
		return nil, ErrTooLarge
	}
	out := make([]byte, rawSize)
	copy(out[0:4], Magic)
	out[4] = Version
	var flags uint8
	if m.SourceKind == "gcode" {
		flags |= FlagSourceGCode
	}
	if m.HasColor {
		flags |= FlagHasColor
	}
	out[5] = flags
	copy(out[6:9], m.FilamentRGB[:])
	// out[9:12] reserved = 0
	putF32 := func(off int, f float32) { binary.LittleEndian.PutUint32(out[off:], math.Float32bits(f)) }
	putF32(12, minV.X)
	putF32(16, minV.Y)
	putF32(20, minV.Z)
	putF32(24, maxV.X)
	putF32(28, maxV.Y)
	putF32(32, maxV.Z)
	binary.LittleEndian.PutUint32(out[36:], uint32(len(m.Vertices)))
	binary.LittleEndian.PutUint32(out[40:], uint32(len(m.Triangles)))

	quant := func(v, lo, hi float32) uint16 {
		span := float64(hi) - float64(lo)
		if span <= 0 {
			return 0
		}
		norm := (float64(v) - float64(lo)) / span
		if norm <= 0 {
			return 0
		}
		if norm >= 1 {
			return 65535
		}
		return uint16(math.Round(norm * 65535.0))
	}

	off := HeaderBytes
	for _, v := range m.Vertices {
		binary.LittleEndian.PutUint16(out[off:], quant(v.X, minV.X, maxV.X))
		binary.LittleEndian.PutUint16(out[off+2:], quant(v.Y, minV.Y, maxV.Y))
		binary.LittleEndian.PutUint16(out[off+4:], quant(v.Z, minV.Z, maxV.Z))
		off += 6
	}
	nv := uint32(len(m.Vertices))
	for _, t := range m.Triangles {
		if t[0] >= nv || t[1] >= nv || t[2] >= nv {
			return nil, ErrInvalid
		}
		binary.LittleEndian.PutUint16(out[off:], uint16(t[0]))
		binary.LittleEndian.PutUint16(out[off+2:], uint16(t[1]))
		binary.LittleEndian.PutUint16(out[off+4:], uint16(t[2]))
		off += 6
	}
	return out, nil
}

// ValidateGzip checks compressed and decompressed limits and structural integrity of gz.
func ValidateGzip(gz []byte) (Meta, error) {
	if len(gz) == 0 || len(gz) > MaxGzipBytes {
		return Meta{}, ErrTooLarge
	}
	raw, err := gunzipBounded(gz)
	if err != nil {
		return Meta{}, err
	}
	meta, _, _, err := parseRawHeaderAndBounds(raw)
	return meta, err
}

// DecodeGzip decompresses, validates, and dequantizes an OP3D payload back into a Mesh.
func DecodeGzip(gz []byte) (*Mesh, error) {
	if len(gz) == 0 || len(gz) > MaxGzipBytes {
		return nil, ErrTooLarge
	}
	raw, err := gunzipBounded(gz)
	if err != nil {
		return nil, err
	}
	meta, minV, maxV, err := parseRawHeaderAndBounds(raw)
	if err != nil {
		return nil, err
	}
	verts := make([]Vec3, meta.VertexCount)
	off := HeaderBytes
	dequant := func(q uint16, lo, hi float32) float32 {
		span := float64(hi) - float64(lo)
		if span <= 0 {
			return lo
		}
		return float32(float64(lo) + (float64(q)/65535.0)*span)
	}
	for i := range verts {
		qx := binary.LittleEndian.Uint16(raw[off:])
		qy := binary.LittleEndian.Uint16(raw[off+2:])
		qz := binary.LittleEndian.Uint16(raw[off+4:])
		verts[i] = Vec3{
			X: dequant(qx, minV.X, maxV.X),
			Y: dequant(qy, minV.Y, maxV.Y),
			Z: dequant(qz, minV.Z, maxV.Z),
		}
		off += 6
	}
	tris := make([][3]uint32, meta.TriangleCount)
	for i := range tris {
		tris[i] = [3]uint32{
			uint32(binary.LittleEndian.Uint16(raw[off:])),
			uint32(binary.LittleEndian.Uint16(raw[off+2:])),
			uint32(binary.LittleEndian.Uint16(raw[off+4:])),
		}
		off += 6
	}
	return &Mesh{
		Vertices:    verts,
		Triangles:   tris,
		FilamentRGB: [3]byte{raw[6], raw[7], raw[8]},
		HasColor:    (raw[5] & FlagHasColor) != 0,
		SourceKind:  meta.SourceKind,
	}, nil
}

func gunzipBounded(gz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip", ErrInvalid)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, MaxRawBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: corrupt gzip stream", ErrInvalid)
	}
	if len(raw) > MaxRawBytes {
		return nil, ErrTooLarge
	}
	return raw, nil
}

func parseRawHeaderAndBounds(raw []byte) (Meta, Vec3, Vec3, error) {
	if len(raw) < HeaderBytes {
		return Meta{}, Vec3{}, Vec3{}, ErrInvalid
	}
	if string(raw[0:4]) != Magic || raw[4] != Version {
		return Meta{}, Vec3{}, Vec3{}, ErrInvalid
	}
	flags := raw[5]
	f32 := func(off int) float32 { return math.Float32frombits(binary.LittleEndian.Uint32(raw[off:])) }
	minV := Vec3{X: f32(12), Y: f32(16), Z: f32(20)}
	maxV := Vec3{X: f32(24), Y: f32(28), Z: f32(32)}
	if !finite32(minV.X) || !finite32(minV.Y) || !finite32(minV.Z) ||
		!finite32(maxV.X) || !finite32(maxV.Y) || !finite32(maxV.Z) ||
		minV.X > maxV.X || minV.Y > maxV.Y || minV.Z > maxV.Z {
		return Meta{}, Vec3{}, Vec3{}, ErrInvalid
	}
	vc := binary.LittleEndian.Uint32(raw[36:])
	tc := binary.LittleEndian.Uint32(raw[40:])
	if vc < 3 || vc > MaxVertices || tc == 0 || tc > MaxTriangles {
		return Meta{}, Vec3{}, Vec3{}, ErrInvalid
	}
	wantLen := HeaderBytes + int(vc)*6 + int(tc)*6
	if len(raw) != wantLen {
		return Meta{}, Vec3{}, Vec3{}, ErrInvalid
	}
	off := HeaderBytes + int(vc)*6
	for i := uint32(0); i < tc; i++ {
		i0 := uint32(binary.LittleEndian.Uint16(raw[off:]))
		i1 := uint32(binary.LittleEndian.Uint16(raw[off+2:]))
		i2 := uint32(binary.LittleEndian.Uint16(raw[off+4:]))
		if i0 >= vc || i1 >= vc || i2 >= vc {
			return Meta{}, Vec3{}, Vec3{}, ErrInvalid
		}
		off += 6
	}
	source := "mesh"
	if (flags & FlagSourceGCode) != 0 {
		source = "gcode"
	}
	rgb := [3]byte{raw[6], raw[7], raw[8]}
	return Meta{
		VertexCount:   int(vc),
		TriangleCount: int(tc),
		FilamentRGB:   ColorHex(rgb, (flags&FlagHasColor) != 0),
		SourceKind:    source,
		RawBytes:      len(raw),
	}, minV, maxV, nil
}
