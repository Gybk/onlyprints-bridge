package model3d

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	max3MFEntries   = 256
	maxModelXMLSize = 32 << 20
	maxGCodeZipSize = 64 << 20
	maxMetaZipSize  = 2 << 20
	maxTransformDep = 16
)

// mat34 represents a 3D affine transform:
// [ m00 m01 m02 tx ]
// [ m10 m11 m12 ty ]
// [ m20 m21 m22 tz ]
type mat34 [12]float64

func identityMat34() mat34 {
	return mat34{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0}
}

func mulMat34(a, b mat34) mat34 {
	return mat34{
		a[0]*b[0] + a[1]*b[4] + a[2]*b[8],
		a[0]*b[1] + a[1]*b[5] + a[2]*b[9],
		a[0]*b[2] + a[1]*b[6] + a[2]*b[10],
		a[0]*b[3] + a[1]*b[7] + a[2]*b[11] + a[3],

		a[4]*b[0] + a[5]*b[4] + a[6]*b[8],
		a[4]*b[1] + a[5]*b[5] + a[6]*b[9],
		a[4]*b[2] + a[5]*b[6] + a[6]*b[10],
		a[4]*b[3] + a[5]*b[7] + a[6]*b[11] + a[7],

		a[8]*b[0] + a[9]*b[4] + a[10]*b[8],
		a[8]*b[1] + a[9]*b[5] + a[10]*b[9],
		a[8]*b[2] + a[9]*b[6] + a[10]*b[10],
		a[8]*b[3] + a[9]*b[7] + a[10]*b[11] + a[11],
	}
}

func (m mat34) apply(v Vec3) Vec3 {
	x, y, z := float64(v.X), float64(v.Y), float64(v.Z)
	return Vec3{
		X: float32(m[0]*x + m[1]*y + m[2]*z + m[3]),
		Y: float32(m[4]*x + m[5]*y + m[6]*z + m[7]),
		Z: float32(m[8]*x + m[9]*y + m[10]*z + m[11]),
	}
}

// 3MF spec stores transform as column-major 4x3:
// "m00 m01 m02  m10 m11 m12  m20 m21 m22  tx ty tz"
func parseTransform(s string) (mat34, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return identityMat34(), nil
	}
	fields := strings.Fields(s)
	if len(fields) != 12 {
		return mat34{}, fmt.Errorf("%w: invalid 3MF transform", ErrInvalid)
	}
	var f [12]float64
	for i, str := range fields {
		v, err := strconv.ParseFloat(str, 64)
		if err != nil {
			return mat34{}, fmt.Errorf("%w: invalid transform number", ErrInvalid)
		}
		f[i] = v
	}
	return mat34{
		f[0], f[3], f[6], f[9],
		f[1], f[4], f[7], f[10],
		f[2], f[5], f[8], f[11],
	}, nil
}

type xmlComponent struct {
	ObjectID  string
	Path      string
	Transform mat34
}

type xmlObject struct {
	ID         string
	Verts      []Vec3
	Tris       [][3]uint32
	Components []xmlComponent
}

type parsedModelDoc struct {
	Objects map[string]*xmlObject
	Items   []struct {
		ObjectID  string
		Transform mat34
	}
}

// Parse3MF parses geometry from a .3mf or .gcode.3mf container. If no triangle
// mesh is found in 3D/*.model, it falls back to Metadata/plate_*.gcode.
func Parse3MF(r io.ReaderAt, size int64) (*Mesh, error) {
	if r == nil || size <= 0 {
		return nil, ErrInvalid
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid 3mf zip", ErrInvalid)
	}
	if len(zr.File) > max3MFEntries {
		return nil, ErrTooLarge
	}

	files := make(map[string]*zip.File, len(zr.File))
	var gcodes []*zip.File
	var rootModel *zip.File
	for _, f := range zr.File {
		norm := cleanZipPath(f.Name)
		if norm == "" || strings.HasSuffix(f.Name, "/") {
			continue
		}
		files[strings.ToLower(norm)] = f
		lower := strings.ToLower(norm)
		if lower == "3d/3dmodel.model" {
			rootModel = f
		}
		if strings.HasPrefix(lower, "metadata/") && strings.HasSuffix(lower, ".gcode") {
			gcodes = append(gcodes, f)
		}
	}

	rgb, hasColor := extract3MFColor(files)

	if rootModel != nil {
		if mesh, err := parse3MFGeometry(rootModel, files); err == nil && len(mesh.Triangles) > 0 {
			if !mesh.HasColor && hasColor {
				mesh.FilamentRGB = rgb
				mesh.HasColor = true
			}
			mesh.SourceKind = "mesh"
			return mesh, nil
		}
	}

	// Fallback: sliced .gcode.3mf often strips mesh triangles and embeds Metadata/plate_*.gcode.
	sort.Slice(gcodes, func(i, j int) bool {
		return strings.ToLower(gcodes[i].Name) < strings.ToLower(gcodes[j].Name)
	})
	for _, gf := range gcodes {
		if gf.UncompressedSize64 > maxGCodeZipSize {
			continue
		}
		rc, err := gf.Open()
		if err != nil {
			continue
		}
		mesh, gerr := ParseGCode(io.LimitReader(rc, maxGCodeZipSize+1))
		_ = rc.Close()
		if gerr == nil && len(mesh.Triangles) > 0 {
			if !mesh.HasColor && hasColor {
				mesh.FilamentRGB = rgb
				mesh.HasColor = true
			}
			return mesh, nil
		}
	}
	return nil, ErrEmpty
}

func cleanZipPath(name string) string {
	name = strings.ReplaceAll(name, `\`, `/`)
	name = strings.TrimLeft(name, `/`)
	c := path.Clean(name)
	if c == "." || strings.HasPrefix(c, "../") {
		return ""
	}
	return c
}

func parse3MFGeometry(root *zip.File, files map[string]*zip.File) (*Mesh, error) {
	docs := make(map[string]*parsedModelDoc)
	rootKey := strings.ToLower(cleanZipPath(root.Name))
	rootDoc, err := parseModelFile(root)
	if err != nil {
		return nil, err
	}
	docs[rootKey] = rootDoc

	loadDoc := func(p string) (*parsedModelDoc, string, error) {
		key := strings.ToLower(cleanZipPath(p))
		if d, ok := docs[key]; ok {
			return d, key, nil
		}
		zf, ok := files[key]
		if !ok {
			return nil, "", ErrInvalid
		}
		d, err := parseModelFile(zf)
		if err != nil {
			return nil, "", err
		}
		docs[key] = d
		return d, key, nil
	}

	out := &Mesh{SourceKind: "mesh"}
	var emit func(docKey string, objID string, xform mat34, depth int) error
	emit = func(docKey, objID string, xform mat34, depth int) error {
		if depth > maxTransformDep {
			return ErrInvalid
		}
		doc := docs[docKey]
		if doc == nil {
			return nil
		}
		obj := doc.Objects[objID]
		if obj == nil {
			return nil
		}
		if len(obj.Verts) > 0 && len(obj.Tris) > 0 {
			base := uint32(len(out.Vertices))
			if int64(base)+int64(len(obj.Verts)) > 2_000_000 || int64(len(out.Triangles))+int64(len(obj.Tris)) > 2_000_000 {
				return ErrTooLarge
			}
			for _, v := range obj.Verts {
				tv := xform.apply(v)
				if !finite32(tv.X) || !finite32(tv.Y) || !finite32(tv.Z) {
					return ErrInvalid
				}
				out.Vertices = append(out.Vertices, tv)
			}
			nv := uint32(len(obj.Verts))
			for _, t := range obj.Tris {
				if t[0] >= nv || t[1] >= nv || t[2] >= nv {
					return ErrInvalid
				}
				out.Triangles = append(out.Triangles, [3]uint32{base + t[0], base + t[1], base + t[2]})
			}
		}
		for _, comp := range obj.Components {
			targetKey := docKey
			if comp.Path != "" {
				var err error
				_, targetKey, err = loadDoc(comp.Path)
				if err != nil {
					return err
				}
			}
			if err := emit(targetKey, comp.ObjectID, mulMat34(xform, comp.Transform), depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	if len(rootDoc.Items) > 0 {
		for _, it := range rootDoc.Items {
			if err := emit(rootKey, it.ObjectID, it.Transform, 0); err != nil {
				return nil, err
			}
		}
	} else {
		// Fallback when <build> has no <item>: emit all top-level mesh objects.
		ids := make([]string, 0, len(rootDoc.Objects))
		for id := range rootDoc.Objects {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if err := emit(rootKey, id, identityMat34(), 0); err != nil {
				return nil, err
			}
		}
	}

	if len(out.Vertices) < 3 || len(out.Triangles) == 0 {
		return nil, ErrEmpty
	}
	return out, nil
}

func parseModelFile(zf *zip.File) (*parsedModelDoc, error) {
	if zf.UncompressedSize64 > maxModelXMLSize {
		return nil, ErrTooLarge
	}
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	dec := xml.NewDecoder(io.LimitReader(rc, maxModelXMLSize+1))
	dec.Entity = map[string]string{} // disable external entities

	doc := &parsedModelDoc{Objects: map[string]*xmlObject{}}
	var curObj *xmlObject
	inVerts := false
	inTris := false
	inBuild := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: malformed 3mf xml", ErrInvalid)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "object":
				id := attrVal(el.Attr, "id")
				if id != "" {
					curObj = &xmlObject{ID: id}
					doc.Objects[id] = curObj
				}
			case "vertices":
				if curObj != nil {
					inVerts = true
				}
			case "triangles":
				if curObj != nil {
					inTris = true
				}
			case "vertex":
				if curObj != nil && inVerts {
					x, ok1 := parseAttrF32(el.Attr, "x")
					y, ok2 := parseAttrF32(el.Attr, "y")
					z, ok3 := parseAttrF32(el.Attr, "z")
					if !ok1 || !ok2 || !ok3 {
						return nil, ErrInvalid
					}
					curObj.Verts = append(curObj.Verts, Vec3{X: x, Y: y, Z: z})
				}
			case "triangle":
				if curObj != nil && inTris {
					v1, ok1 := parseAttrU32(el.Attr, "v1")
					v2, ok2 := parseAttrU32(el.Attr, "v2")
					v3, ok3 := parseAttrU32(el.Attr, "v3")
					if !ok1 || !ok2 || !ok3 {
						return nil, ErrInvalid
					}
					curObj.Tris = append(curObj.Tris, [3]uint32{v1, v2, v3})
				}
			case "component":
				if curObj != nil {
					oid := attrVal(el.Attr, "objectid")
					if oid != "" {
						xf, err := parseTransform(attrVal(el.Attr, "transform"))
						if err != nil {
							return nil, err
						}
						curObj.Components = append(curObj.Components, xmlComponent{
							ObjectID:  oid,
							Path:      attrVal(el.Attr, "path"),
							Transform: xf,
						})
					}
				}
			case "build":
				inBuild = true
			case "item":
				if inBuild {
					oid := attrVal(el.Attr, "objectid")
					if oid != "" {
						xf, err := parseTransform(attrVal(el.Attr, "transform"))
						if err != nil {
							return nil, err
						}
						doc.Items = append(doc.Items, struct {
							ObjectID  string
							Transform mat34
						}{ObjectID: oid, Transform: xf})
					}
				}
			}
		case xml.EndElement:
			switch el.Name.Local {
			case "object":
				curObj = nil
				inVerts = false
				inTris = false
			case "vertices":
				inVerts = false
			case "triangles":
				inTris = false
			case "build":
				inBuild = false
			}
		}
	}
	return doc, nil
}

func attrVal(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func parseAttrF32(attrs []xml.Attr, local string) (float32, bool) {
	v := attrVal(attrs, local)
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 32)
	if err != nil || !finite32(float32(f)) {
		return 0, false
	}
	return float32(f), true
}

func parseAttrU32(attrs []xml.Attr, local string) (uint32, bool) {
	v := attrVal(attrs, local)
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), err == nil
}

var hexColorRE = regexp.MustCompile(`#([0-9a-fA-F]{6})\b`)

func parseHexColor(s string) ([3]byte, bool) {
	m := hexColorRE.FindStringSubmatch(s)
	if len(m) != 2 {
		return [3]byte{}, false
	}
	v, err := strconv.ParseUint(m[1], 16, 24)
	if err != nil {
		return [3]byte{}, false
	}
	return [3]byte{byte(v >> 16), byte(v >> 8), byte(v)}, true
}

func extract3MFColor(files map[string]*zip.File) ([3]byte, bool) {
	for _, name := range []string{"metadata/slice_info.config", "metadata/project_settings.config"} {
		zf := files[name]
		if zf == nil || zf.UncompressedSize64 > maxMetaZipSize {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxMetaZipSize))
		_ = rc.Close()
		if err != nil {
			continue
		}
		if strings.HasSuffix(name, "project_settings.config") {
			var cfg struct {
				FilamentColour []string `json:"filament_colour"`
			}
			if json.Unmarshal(bytes.TrimSpace(b), &cfg) == nil {
				for _, c := range cfg.FilamentColour {
					if rgb, ok := parseHexColor(c); ok {
						return rgb, true
					}
				}
			}
		}
		// slice_info.config contains <filament ... color="#RRGGBB"/>
		if idx := bytes.Index(bytes.ToLower(b), []byte("color=")); idx >= 0 {
			window := string(b[idx:min(len(b), idx+64)])
			if rgb, ok := parseHexColor(window); ok {
				return rgb, true
			}
		}
		if idx := bytes.Index(bytes.ToLower(b), []byte("filament_colour")); idx >= 0 {
			window := string(b[idx:min(len(b), idx+128)])
			if rgb, ok := parseHexColor(window); ok {
				return rgb, true
			}
		}
	}
	return [3]byte{}, false
}
