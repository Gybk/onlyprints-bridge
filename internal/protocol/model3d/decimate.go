package model3d

import "math"

// Decimate reduces m via deterministic 3D vertex clustering until both
// len(Vertices) <= maxVerts and len(Triangles) <= maxTris.
func Decimate(m *Mesh, maxVerts, maxTris int) *Mesh {
	if m == nil {
		return &Mesh{}
	}
	if maxVerts < 3 {
		maxVerts = 3
	}
	if maxTris < 1 {
		maxTris = 1
	}

	cur := compactClean(m)
	if len(cur.Vertices) <= maxVerts && len(cur.Triangles) <= maxTris {
		return cur
	}
	if len(cur.Vertices) < 3 || len(cur.Triangles) == 0 {
		return cur
	}

	// Binary search the largest grid resolution [2..512] that stays within bounds.
	lo, hi := 2, 512
	var best *Mesh
	for lo <= hi {
		mid := (lo + hi) / 2
		cand := clusterGrid(cur, mid)
		if len(cand.Vertices) <= maxVerts && len(cand.Triangles) <= maxTris {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best == nil {
		best = clusterGrid(cur, 2)
	}
	// If extreme fan triangles still exceed maxTris even on a coarse grid,
	// uniformly stride triangles as a last resort, then compact.
	if len(best.Triangles) > maxTris {
		kept := make([][3]uint32, 0, maxTris)
		total := len(best.Triangles)
		for i := 0; i < maxTris; i++ {
			idx := (i * total) / maxTris
			kept = append(kept, best.Triangles[idx])
		}
		best = compactClean(&Mesh{
			Vertices:    best.Vertices,
			Triangles:   kept,
			FilamentRGB: best.FilamentRGB,
			HasColor:    best.HasColor,
			SourceKind:  best.SourceKind,
		})
	}
	return best
}

func compactClean(m *Mesh) *Mesh {
	nv := uint32(len(m.Vertices))
	validVert := make([]bool, len(m.Vertices))
	for i, v := range m.Vertices {
		validVert[i] = finite32(v.X) && finite32(v.Y) && finite32(v.Z)
	}
	used := make([]bool, len(m.Vertices))
	tris := make([][3]uint32, 0, len(m.Triangles))
	for _, t := range m.Triangles {
		a, b, c := t[0], t[1], t[2]
		if a >= nv || b >= nv || c >= nv || a == b || b == c || a == c {
			continue
		}
		if !validVert[a] || !validVert[b] || !validVert[c] {
			continue
		}
		used[a], used[b], used[c] = true, true, true
		tris = append(tris, [3]uint32{a, b, c})
	}
	remap := make([]uint32, len(m.Vertices))
	verts := make([]Vec3, 0, min(len(m.Vertices), MaxVertices))
	for i, ok := range used {
		if ok {
			remap[i] = uint32(len(verts))
			verts = append(verts, m.Vertices[i])
		}
	}
	for i, t := range tris {
		tris[i] = [3]uint32{remap[t[0]], remap[t[1]], remap[t[2]]}
	}
	source := m.SourceKind
	if source == "" {
		source = "mesh"
	}
	return &Mesh{
		Vertices:    verts,
		Triangles:   tris,
		FilamentRGB: m.FilamentRGB,
		HasColor:    m.HasColor,
		SourceKind:  source,
	}
}

func clusterGrid(m *Mesh, res int) *Mesh {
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
	spanX := math.Max(float64(maxV.X-minV.X), 1e-4)
	spanY := math.Max(float64(maxV.Y-minV.Y), 1e-4)
	spanZ := math.Max(float64(maxV.Z-minV.Z), 1e-4)
	scale := float64(res - 1)

	type accum struct {
		sx, sy, sz float64
		count      int
		id         uint32
	}
	cells := make(map[uint64]*accum, min(len(m.Vertices), res*res*4))
	vMap := make([]uint32, len(m.Vertices))
	var outVerts []Vec3

	for i, v := range m.Vertices {
		gx := uint64(math.Round((float64(v.X-minV.X) / spanX) * scale))
		gy := uint64(math.Round((float64(v.Y-minV.Y) / spanY) * scale))
		gz := uint64(math.Round((float64(v.Z-minV.Z) / spanZ) * scale))
		key := (gx << 40) | (gy << 20) | gz
		c, ok := cells[key]
		if !ok {
			c = &accum{id: uint32(len(outVerts))}
			cells[key] = c
			outVerts = append(outVerts, Vec3{})
		}
		c.sx += float64(v.X)
		c.sy += float64(v.Y)
		c.sz += float64(v.Z)
		c.count++
		vMap[i] = c.id
	}
	for _, c := range cells {
		n := float64(c.count)
		outVerts[c.id] = Vec3{X: float32(c.sx / n), Y: float32(c.sy / n), Z: float32(c.sz / n)}
	}

	type triKey struct{ a, b, c uint32 }
	seenTris := make(map[triKey]struct{}, len(m.Triangles))
	outTris := make([][3]uint32, 0, len(m.Triangles))
	for _, t := range m.Triangles {
		a, b, c := vMap[t[0]], vMap[t[1]], vMap[t[2]]
		if a == b || b == c || a == c {
			continue
		}
		// Canonicalize rotation to avoid exact duplicates while preserving winding.
		k := triKey{a, b, c}
		if b < a && b < c {
			k = triKey{b, c, a}
		} else if c < a && c < b {
			k = triKey{c, a, b}
		}
		if _, dup := seenTris[k]; dup {
			continue
		}
		seenTris[k] = struct{}{}
		outTris = append(outTris, [3]uint32{a, b, c})
	}
	return compactClean(&Mesh{
		Vertices:    outVerts,
		Triangles:   outTris,
		FilamentRGB: m.FilamentRGB,
		HasColor:    m.HasColor,
		SourceKind:  m.SourceKind,
	})
}
