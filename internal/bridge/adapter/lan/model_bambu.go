package lan

import (
	"bytes"
	"net/url"
	"path"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/model3d"
)

// BambuFTPSCandidates builds candidate FTPS paths and fuzzy directory-search
// hints from Bambu MQTT/HA gcode_file and subtask_name values.
func BambuFTPSCandidates(file, subtask string) (candidates, hints []string) {
	addCand := func(p string) {
		p = strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)
		if p == "" || hasCTL(p) || strings.Contains(p, "..") {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		p = path.Clean(p)
		if p == "/" || p == "." {
			return
		}
		candidates = append(candidates, p)
	}

	base := strings.TrimSpace(BaseName(file))
	sub := strings.TrimSpace(BaseName(subtask))

	lowFile := strings.ToLower(file)
	if strings.HasSuffix(lowFile, ".gcode.3mf") || strings.HasSuffix(lowFile, ".3mf") {
		addCand(file)
		if base != "" {
			addCand("/cache/" + base)
			addCand("/" + base)
		}
	}

	seenStems := map[string]struct{}{}
	for _, rawStem := range []string{sub, stripModelExts(base)} {
		if rawStem == "" || strings.ContainsAny(rawStem, `/\`) {
			continue
		}
		if _, dup := seenStems[rawStem]; dup {
			continue
		}
		seenStems[rawStem] = struct{}{}
		addCand("/cache/" + rawStem + ".gcode.3mf")
		addCand("/cache/" + rawStem + ".3mf")
		addCand("/" + rawStem + ".gcode.3mf")
		addCand("/" + rawStem + ".3mf")
	}

	if strings.HasSuffix(strings.ToLower(base), ".gcode") {
		addCand("/cache/" + base)
		addCand("/" + base)
	}

	if sub != "" {
		hints = append(hints, sub)
	}
	if base != "" {
		hints = append(hints, base)
	}
	return candidates, hints
}

// DecodeModelFile parses a downloaded .3mf, .gcode, or .stl file into a compressed OP3D PrintModel.
func DecodeModelFile(data []byte, filename, overrideRGB string) (*adapter.PrintModel, error) {
	if len(data) == 0 {
		return nil, model3d.ErrEmpty
	}
	low := strings.ToLower(filename)
	var (
		mesh *model3d.Mesh
		err  error
	)
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) || strings.HasSuffix(low, ".3mf"):
		mesh, err = model3d.Parse3MF(bytes.NewReader(data), int64(len(data)))
	case strings.HasSuffix(low, ".stl"):
		mesh, err = model3d.ParseSTL(bytes.NewReader(data))
	default:
		mesh, err = model3d.ParseGCode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, err
	}
	return adapter.BuildPrintModel(mesh, overrideRGB)
}

func stripModelExts(name string) string {
	low := strings.ToLower(name)
	for _, ext := range []string{".gcode.3mf", ".3mf", ".gcode", ".stl"} {
		if strings.HasSuffix(low, ext) {
			return name[:len(name)-len(ext)]
		}
	}
	return name
}

// EscapeRelPath validates and segment-escapes a relative file path for LAN REST APIs.
func EscapeRelPath(p string) (string, bool) {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)
	p = strings.TrimLeft(p, `/`)
	if p == "" || strings.ContainsAny(p, "?#\r\n\x00") {
		return "", false
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "" || s == "." || s == ".." {
			return "", false
		}
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/"), true
}
