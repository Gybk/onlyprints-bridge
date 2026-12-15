package model3d

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

const (
	maxSTLReadBytes = 64 << 20
	maxSTLTriangles = 1_500_000
)

// ParseSTL reads either a binary or ASCII STL stream into a Mesh.
func ParseSTL(r io.Reader) (*Mesh, error) {
	if r == nil {
		return nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(r, maxSTLReadBytes+1))
	if err != nil {
		return nil, ErrInvalid
	}
	if len(data) > maxSTLReadBytes {
		return nil, ErrTooLarge
	}
	if len(data) < 15 {
		return nil, ErrEmpty
	}

	// Binary STL size must equal 84 + 50*triCount exactly.
	if len(data) >= 84 {
		triCount := binary.LittleEndian.Uint32(data[80:84])
		if triCount > 0 && triCount <= maxSTLTriangles && int64(84)+int64(triCount)*50 == int64(len(data)) {
			return parseBinarySTL(data, triCount)
		}
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("solid")) {
		return parseASCIISTL(data)
	}
	return nil, ErrInvalid
}

func parseBinarySTL(data []byte, triCount uint32) (*Mesh, error) {
	verts := make([]Vec3, 0, int(triCount)*3)
	tris := make([][3]uint32, 0, triCount)
	readVec := func(off int) (Vec3, error) {
		f := func(o int) float32 { return math.Float32frombits(binary.LittleEndian.Uint32(data[o:])) }
		v := Vec3{X: f(off), Y: f(off + 4), Z: f(off + 8)}
		if !finite32(v.X) || !finite32(v.Y) || !finite32(v.Z) {
			return Vec3{}, ErrInvalid
		}
		return v, nil
	}
	off := 84
	for i := uint32(0); i < triCount; i++ {
		v0, err0 := readVec(off + 12)
		v1, err1 := readVec(off + 24)
		v2, err2 := readVec(off + 36)
		if err0 != nil || err1 != nil || err2 != nil {
			return nil, errors.Join(err0, err1, err2)
		}
		base := uint32(len(verts))
		verts = append(verts, v0, v1, v2)
		tris = append(tris, [3]uint32{base, base + 1, base + 2})
		off += 50
	}
	if len(tris) == 0 {
		return nil, ErrEmpty
	}
	return &Mesh{Vertices: verts, Triangles: tris, SourceKind: "mesh"}, nil
}

func parseASCIISTL(data []byte) (*Mesh, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	var verts []Vec3
	var tris [][3]uint32
	var triVerts [3]Vec3
	vi := 0

	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) == 4 && strings.EqualFold(fields[0], "vertex") {
			x, e1 := strconv.ParseFloat(fields[1], 32)
			y, e2 := strconv.ParseFloat(fields[2], 32)
			z, e3 := strconv.ParseFloat(fields[3], 32)
			if e1 != nil || e2 != nil || e3 != nil || !finite32(float32(x)) || !finite32(float32(y)) || !finite32(float32(z)) {
				return nil, fmt.Errorf("%w: invalid ascii stl vertex", ErrInvalid)
			}
			triVerts[vi] = Vec3{X: float32(x), Y: float32(y), Z: float32(z)}
			vi++
			if vi == 3 {
				if len(tris) >= maxSTLTriangles {
					return nil, ErrTooLarge
				}
				base := uint32(len(verts))
				verts = append(verts, triVerts[0], triVerts[1], triVerts[2])
				tris = append(tris, [3]uint32{base, base + 1, base + 2})
				vi = 0
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, ErrInvalid
	}
	if len(tris) == 0 {
		return nil, ErrEmpty
	}
	return &Mesh{Vertices: verts, Triangles: tris, SourceKind: "mesh"}, nil
}
