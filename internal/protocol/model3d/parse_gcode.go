package model3d

import (
	"bufio"
	"io"
	"math"
	"strconv"
	"strings"
)

const maxGCodeReadBytes = 64 << 20

type gcodeSeg struct {
	x0, y0, z0  float32
	x1, y1, z1  float32
	h           float32
	isOuter     bool
	beforeLayer bool
}

// ParseGCode builds a lightweight vertical-wall 3D shell mesh from sliced G-code.
// It filters out prime/wipe towers, skirts, brims, and pre-layer purge lines.
func ParseGCode(r io.Reader) (*Mesh, error) {
	if r == nil {
		return nil, ErrInvalid
	}
	lr := &io.LimitedReader{R: r, N: maxGCodeReadBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)

	absXYZ := true
	absE := true
	var x, y, z, e float64
	var layerZ float64
	var prevLayerZ float64
	estLayerH := 0.2

	seenLayerMarker := false
	inLayer := false
	seenTypeMarker := false
	curType := ""

	var rgb [3]byte
	var hasColor bool

	var rawSegs []gcodeSeg
	var layerZs []float64

	skipSection := func(typ string) bool {
		switch typ {
		case "prime tower", "wipe tower", "skirt", "brim", "custom":
			return true
		}
		return false
	}
	outerSection := func(typ string) bool {
		switch typ {
		case "outer wall", "external perimeter", "wall-outer", "top surface", "overhang wall", "bridge":
			return true
		}
		return false
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			comment := strings.TrimSpace(line[semi+1:])
			line = strings.TrimSpace(line[:semi])
			lc := strings.ToLower(comment)
			switch {
			case !hasColor && strings.HasPrefix(lc, "filament_colour"):
				if parsed, ok := parseHexColor(comment); ok {
					rgb, hasColor = parsed, true
				}
			case strings.HasPrefix(lc, "type:"):
				seenTypeMarker = true
				curType = strings.TrimSpace(strings.TrimPrefix(lc, "type:"))
			case strings.HasPrefix(lc, "layer_change"), strings.HasPrefix(lc, "layer:"):
				seenLayerMarker = true
				inLayer = true
			}
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		cmd := strings.ToUpper(fields[0])
		switch cmd {
		case "G90":
			absXYZ = true
		case "G91":
			absXYZ = false
		case "M82":
			absE = true
		case "M83":
			absE = false
		case "G92":
			for _, f := range fields[1:] {
				if len(f) < 2 {
					continue
				}
				val, err := strconv.ParseFloat(f[1:], 64)
				if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
					continue
				}
				switch f[0] {
				case 'X', 'x':
					x = val
				case 'Y', 'y':
					y = val
				case 'Z', 'z':
					z = val
				case 'E', 'e':
					e = val
				}
			}
		case "G0", "G1":
			nx, ny, nz, ne := x, y, z, e
			hasE := false
			for _, f := range fields[1:] {
				if len(f) < 2 {
					continue
				}
				val, err := strconv.ParseFloat(f[1:], 64)
				if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
					continue
				}
				switch f[0] {
				case 'X', 'x':
					if absXYZ {
						nx = val
					} else {
						nx = x + val
					}
				case 'Y', 'y':
					if absXYZ {
						ny = val
					} else {
						ny = y + val
					}
				case 'Z', 'z':
					if absXYZ {
						nz = val
					} else {
						nz = z + val
					}
				case 'E', 'e':
					hasE = true
					if absE {
						ne = val
					} else {
						ne = e + val
					}
				}
			}
			de := ne - e
			if hasE && de > 1e-5 {
				dx := nx - x
				dy := ny - y
				if dx*dx+dy*dy > 1e-4 {
					if !skipSection(curType) && nz >= 0 {
						if nz > layerZ+1e-3 {
							if layerZ > 0 && nz-prevLayerZ > 0.02 && nz-prevLayerZ < 2.0 {
								estLayerH = nz - prevLayerZ
							}
							prevLayerZ = layerZ
							layerZ = nz
							layerZs = append(layerZs, nz)
						}
						rawSegs = append(rawSegs, gcodeSeg{
							x0: float32(x), y0: float32(y), z0: float32(nz),
							x1: float32(nx), y1: float32(ny), z1: float32(nz),
							h:           float32(estLayerH),
							isOuter:     !seenTypeMarker || outerSection(curType),
							beforeLayer: !inLayer,
						})
					}
				}
			}
			x, y, z, e = nx, ny, nz, ne
		}
	}
	if lr.N <= 0 {
		return nil, ErrTooLarge
	}
	if err := sc.Err(); err != nil {
		return nil, ErrInvalid
	}

	// Drop pre-layer purge lines when slicer layer markers exist, and prefer outer shells.
	filtered := make([]gcodeSeg, 0, len(rawSegs))
	chosen := make([]gcodeSeg, 0, len(rawSegs))
	for _, s := range rawSegs {
		if seenLayerMarker && s.beforeLayer {
			continue
		}
		filtered = append(filtered, s)
		if !seenTypeMarker || s.isOuter {
			chosen = append(chosen, s)
		}
	}
	if len(chosen) < 4 {
		chosen = filtered
	}
	if len(chosen) == 0 {
		return nil, ErrEmpty
	}

	// Adaptive XY thinning to keep vertex/triangle count fast and compact before Decimate.
	const maxSegs = 22000
	stepStride := 1
	if len(chosen) > maxSegs {
		stepStride = (len(chosen) + maxSegs - 1) / maxSegs
	}

	verts := make([]Vec3, 0, min(len(chosen), maxSegs)*4)
	tris := make([][3]uint32, 0, min(len(chosen), maxSegs)*2)
	for i := 0; i < len(chosen); i += stepStride {
		s := chosen[i]
		h := s.h
		if h <= 0.02 || h > 2.0 {
			h = 0.2
		}
		zTop := s.z0
		zBot := s.z0 - h
		if zBot < 0 {
			zBot = 0
		}
		if zTop <= zBot {
			zTop = zBot + h
		}
		base := uint32(len(verts))
		verts = append(verts,
			Vec3{X: s.x0, Y: s.y0, Z: zBot},
			Vec3{X: s.x1, Y: s.y1, Z: zBot},
			Vec3{X: s.x1, Y: s.y1, Z: zTop},
			Vec3{X: s.x0, Y: s.y0, Z: zTop},
		)
		tris = append(tris,
			[3]uint32{base, base + 1, base + 2},
			[3]uint32{base, base + 2, base + 3},
		)
	}
	return Decimate(&Mesh{
		Vertices:    verts,
		Triangles:   tris,
		FilamentRGB: rgb,
		HasColor:    hasColor,
		SourceKind:  "gcode",
	}, MaxVertices, MaxTriangles), nil
}
