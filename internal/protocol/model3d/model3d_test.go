package model3d

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"
)

func testBoxMesh() *Mesh {
	return &Mesh{
		Vertices: []Vec3{
			{0, 0, 0}, {10, 0, 0}, {10, 10, 0}, {0, 10, 0},
			{0, 0, 10}, {10, 0, 10}, {10, 10, 10}, {0, 10, 10},
		},
		Triangles: [][3]uint32{
			{0, 2, 1}, {0, 3, 2},
			{4, 5, 6}, {4, 6, 7},
			{0, 1, 5}, {0, 5, 4},
			{1, 2, 6}, {1, 6, 5},
			{2, 3, 7}, {2, 7, 6},
			{3, 0, 4}, {3, 4, 7},
		},
		FilamentRGB: [3]byte{0xff, 0x6a, 0x1a},
		HasColor:    true,
		SourceKind:  "mesh",
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	m := testBoxMesh()
	gz, err := EncodeGzip(m)
	if err != nil {
		t.Fatalf("EncodeGzip: %v", err)
	}
	meta, err := ValidateGzip(gz)
	if err != nil {
		t.Fatalf("ValidateGzip: %v", err)
	}
	if meta.VertexCount != 8 || meta.TriangleCount != 12 || meta.FilamentRGB != "#ff6a1a" || meta.SourceKind != "mesh" {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	dec, err := DecodeGzip(gz)
	if err != nil {
		t.Fatalf("DecodeGzip: %v", err)
	}
	if len(dec.Vertices) != 8 || len(dec.Triangles) != 12 || !dec.HasColor || dec.FilamentRGB != m.FilamentRGB {
		t.Fatalf("decoded mismatch: %+v", dec)
	}
	for i := range m.Vertices {
		if math.Abs(float64(dec.Vertices[i].X-m.Vertices[i].X)) > 0.01 ||
			math.Abs(float64(dec.Vertices[i].Y-m.Vertices[i].Y)) > 0.01 ||
			math.Abs(float64(dec.Vertices[i].Z-m.Vertices[i].Z)) > 0.01 {
			t.Fatalf("vertex %d quant error: got %+v want %+v", i, dec.Vertices[i], m.Vertices[i])
		}
	}
}

func TestValidateRejectsBombsAndBadFields(t *testing.T) {
	// Gzip bomb (> MaxRawBytes decompressed)
	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	chunk := bytes.Repeat([]byte("A"), 64<<10)
	for i := 0; i < (MaxRawBytes>>16)+2; i++ {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	if _, err := ValidateGzip(bomb.Bytes()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for gzip bomb, got %v", err)
	}

	// Out-of-range triangle index
	raw := make([]byte, HeaderBytes+3*6+6)
	copy(raw[0:4], Magic)
	raw[4] = Version
	binary.LittleEndian.PutUint32(raw[24:], math.Float32bits(10))
	binary.LittleEndian.PutUint32(raw[28:], math.Float32bits(10))
	binary.LittleEndian.PutUint32(raw[32:], math.Float32bits(10))
	binary.LittleEndian.PutUint32(raw[36:], 3)
	binary.LittleEndian.PutUint32(raw[40:], 1)
	binary.LittleEndian.PutUint16(raw[HeaderBytes+3*6+4:], 99) // bad index
	var badGz bytes.Buffer
	bw := gzip.NewWriter(&badGz)
	_, _ = bw.Write(raw)
	_ = bw.Close()
	if _, err := ValidateGzip(badGz.Bytes()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for bad index, got %v", err)
	}
}

func TestDecimateLargeMesh(t *testing.T) {
	// Build >100k triangles grid mesh.
	const grid = 230
	verts := make([]Vec3, 0, (grid+1)*(grid+1))
	for y := 0; y <= grid; y++ {
		for x := 0; x <= grid; x++ {
			verts = append(verts, Vec3{X: float32(x), Y: float32(y), Z: float32(math.Sin(float64(x)/10) * 5)})
		}
	}
	tris := make([][3]uint32, 0, grid*grid*2)
	for y := 0; y < grid; y++ {
		for x := 0; x < grid; x++ {
			i := uint32(y*(grid+1) + x)
			tris = append(tris, [3]uint32{i, i + 1, i + grid + 1}, [3]uint32{i + 1, i + grid + 2, i + grid + 1})
		}
	}
	if len(tris) <= 100000 {
		t.Fatalf("expected >100k tris, got %d", len(tris))
	}
	gz, err := EncodeGzip(&Mesh{Vertices: verts, Triangles: tris, SourceKind: "mesh"})
	if err != nil {
		t.Fatalf("EncodeGzip large mesh: %v", err)
	}
	meta, err := ValidateGzip(gz)
	if err != nil {
		t.Fatalf("ValidateGzip large mesh: %v", err)
	}
	if meta.VertexCount > MaxVertices || meta.TriangleCount > MaxTriangles || len(gz) > MaxGzipBytes {
		t.Fatalf("limits exceeded after decimation: %+v gz=%d", meta, len(gz))
	}
}

func buildZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParse3MFProductionExtensionAndTransform(t *testing.T) {
	zb := buildZip(t, map[string]string{
		"3D/3dmodel.model": `<?xml version="1.0" encoding="UTF-8"?>
<model xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02"
       xmlns:p="http://schemas.microsoft.com/3dmanufacturing/production/2015/06">
  <resources>
    <object id="2" type="model">
      <components>
        <component p:path="/3D/Objects/part.model" objectid="1" transform="1 0 0 0 1 0 0 0 1 10 20 0"/>
      </components>
    </object>
  </resources>
  <build>
    <item objectid="2" transform="1 0 0 0 1 0 0 0 1 5 0 3"/>
  </build>
</model>`,
		"3D/Objects/part.model": `<?xml version="1.0" encoding="UTF-8"?>
<model xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
  <resources>
    <object id="1" type="model">
      <mesh>
        <vertices>
          <vertex x="0" y="0" z="0"/><vertex x="2" y="0" z="0"/><vertex x="0" y="2" z="0"/><vertex x="0" y="0" z="2"/>
        </vertices>
        <triangles>
          <triangle v1="0" v2="2" v3="1"/><triangle v1="0" v2="1" v3="3"/><triangle v1="1" v2="2" v3="3"/><triangle v1="2" v2="0" v3="3"/>
        </triangles>
      </mesh>
    </object>
  </resources>
</model>`,
		"Metadata/slice_info.config": `<config><plate><filament id="1" color="#13A08E"/></plate></config>`,
	})
	m, err := Parse3MF(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatalf("Parse3MF: %v", err)
	}
	if m.SourceKind != "mesh" || !m.HasColor || ColorHex(m.FilamentRGB, m.HasColor) != "#13a08e" {
		t.Fatalf("unexpected metadata: %+v", m)
	}
	// First vertex (0,0,0) translated by (10,20,0) + (5,0,3) = (15,20,3).
	if m.Vertices[0] != (Vec3{15, 20, 3}) {
		t.Fatalf("transform not applied: got %+v", m.Vertices[0])
	}
}

func TestParse3MFGCodeFallbackAndColor(t *testing.T) {
	gcode := `; generated by OrcaSlicer
; filament_colour = #FF6A1A
G90
M83
G1 X5 Y5 E2.0 ; purge before layer
;LAYER_CHANGE
;Z:0.2
;TYPE:Skirt
G1 X1 Y1 Z0.2 E0.1
G1 X2 Y1 E0.1
;TYPE:Outer wall
G1 X10 Y10 Z0.2
G1 X30 Y10 E1.2
G1 X30 Y30 E1.2
G1 X10 Y30 E1.2
G1 X10 Y10 E1.2
;LAYER_CHANGE
;Z:0.4
;TYPE:Outer wall
G1 X10 Y10 Z0.4
G1 X30 Y10 E1.2
`
	zb := buildZip(t, map[string]string{
		"3D/3dmodel.model":       `<model><resources/><build/></model>`,
		"Metadata/plate_1.gcode": gcode,
	})
	m, err := Parse3MF(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatalf("Parse3MF gcode fallback: %v", err)
	}
	if m.SourceKind != "gcode" || !m.HasColor || ColorHex(m.FilamentRGB, m.HasColor) != "#ff6a1a" {
		t.Fatalf("unexpected gcode fallback mesh: %+v", m)
	}
	for _, v := range m.Vertices {
		// Skirt (1,1)-(2,1) and purge (5,5) must be excluded.
		if v.X < 9.5 || v.Y < 9.5 {
			t.Fatalf("skirt/purge leaked into mesh: %+v", v)
		}
	}
}

func TestParseBinaryAndASCIISTL(t *testing.T) {
	ascii := `solid tri
facet normal 0 0 1
outer loop
vertex 0 0 0
vertex 10 0 0
vertex 0 10 0
endloop
endfacet
endsolid tri`
	m1, err := ParseSTL(bytes.NewBufferString(ascii))
	if err != nil || len(m1.Triangles) != 1 {
		t.Fatalf("ASCII STL failed: %v %+v", err, m1)
	}

	// Binary STL with 1 triangle
	bin := make([]byte, 84+50)
	copy(bin, "binary stl test")
	binary.LittleEndian.PutUint32(bin[80:84], 1)
	putF := func(off int, val float32) { binary.LittleEndian.PutUint32(bin[off:], math.Float32bits(val)) }
	putF(84+12, 0)
	putF(84+16, 0)
	putF(84+20, 0)
	putF(84+24, 5)
	putF(84+28, 0)
	putF(84+32, 0)
	putF(84+36, 0)
	putF(84+40, 5)
	putF(84+44, 5)
	m2, err := ParseSTL(bytes.NewReader(bin))
	if err != nil || len(m2.Triangles) != 1 || fmt.Sprint(m2.Vertices[2]) != "{0 5 5}" {
		t.Fatalf("Binary STL failed: %v %+v", err, m2)
	}
}
