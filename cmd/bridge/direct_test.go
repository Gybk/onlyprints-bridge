package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/bambudirect"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/hybrid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/moonraker"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/octoprint"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/prusalink"
)

const (
	testSerial = "01P00A391800123"
	testAccess = "a1B2c3D4"
	testAPIKey = "RESTKEYsecret42"
)

func TestBuildDirectAdapters(t *testing.T) {
	dir := t.TempDir()
	specs := []printerSpec{
		{Type: "bambu_direct", LocalRef: "p1s", Model: "P1S", Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess},
		{Type: "bambu_direct", LocalRef: "a1", Model: "A1", Host: "printer-a1.local", Serial: "03919A311200456", AccessCode: testAccess, VideoRTSPURL: "rtsp://192.168.50.60:554/cam"},
		{Type: "moonraker", LocalRef: "voron", BaseURL: "http://192.168.50.70:7125", APIKey: testAPIKey},
		{Type: "prusalink", LocalRef: "mk4", BaseURL: "http://192.168.50.71", APIKey: testAPIKey, Go2RTCURL: "http://127.0.0.1:1984", Go2RTCSource: "mk4"},
		{Type: "octoprint", LocalRef: "ender", BaseURL: "http://octopi.local", APIKey: testAPIKey, RTSPURL: "rtsp://192.168.50.72:8554/cam"},
		{Type: "bambu_ha", LocalRef: "lab", HAURL: "http://127.0.0.1:1", HAToken: "fixture", EntityPrefix: "lab", RTSPURL: "rtsp://localhost:554"},
	}
	ads, err := buildAdapters(specs, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ads[0].(*bambudirect.Adapter); !ok {
		t.Fatalf("p1s: %T", ads[0])
	}
	if _, err := ads[0].VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal("P1S without camera must report ErrUnsupported", err)
	}
	for i, want := range map[int]any{1: (*bambudirect.Adapter)(nil), 2: (*moonraker.Adapter)(nil), 3: (*prusalink.Adapter)(nil), 4: (*octoprint.Adapter)(nil)} {
		h, ok := ads[i].(*hybrid.Adapter)
		if i == 2 {
			if ok {
				t.Fatal("moonraker without video must not be wrapped")
			}
			continue
		}
		if !ok {
			t.Fatalf("%d: %T not wrapped in hybrid", i, ads[i])
		}
		tel, _ := h.Unwrap()
		if typeName(tel) != typeName(want) {
			t.Fatalf("%d: inner %T", i, tel)
		}
		if caps := strings.Join(h.Capabilities(), ","); !strings.Contains(caps, "video_h264") || !strings.Contains(caps, "telemetry") {
			t.Fatal(caps)
		}
	}
	src, err := ads[3].VideoSource(context.Background())
	if err != nil || src.Container != adapter.ContainerFMP4 {
		t.Fatal(src, err)
	}
	if _, err := ads[2].VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal(err)
	}
	for _, a := range ads {
		if c, ok := a.(interface{ Close() error }); ok {
			c.Close()
		}
	}
}

func typeName(v any) string {
	switch v.(type) {
	case *bambudirect.Adapter:
		return "bambu_direct"
	case *moonraker.Adapter:
		return "moonraker"
	case *prusalink.Adapter:
		return "prusalink"
	case *octoprint.Adapter:
		return "octoprint"
	}
	return "other"
}

func TestBuildDirectAdaptersFailClosed(t *testing.T) {
	dir := t.TempDir()
	direct := printerSpec{Type: "bambu_direct", LocalRef: "p1s", Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess}
	rest := printerSpec{Type: "prusalink", LocalRef: "mk4", BaseURL: "http://192.168.50.71", APIKey: testAPIKey}
	for name, sp := range map[string]printerSpec{
		"public host":     func() printerSpec { s := direct; s.Host = "8.8.8.8"; return s }(),
		"bad access":      func() printerSpec { s := direct; s.AccessCode = "x"; return s }(),
		"missing serial":  func() printerSpec { s := direct; s.Serial = ""; return s }(),
		"public base url": func() printerSpec { s := rest; s.BaseURL = "https://93.184.216.34"; return s }(),
		"rest actions":    func() printerSpec { s := rest; s.ActionsEnabled = true; return s }(),
		"two cameras": func() printerSpec {
			s := rest
			s.RTSPURL, s.VideoRTSPURL = "rtsp://192.168.50.72/a", "rtsp://192.168.50.72/b"
			return s
		}(),
		"rtsp and go2rtc": func() printerSpec {
			s := direct
			s.VideoRTSPURL, s.Go2RTCSource = "rtsp://192.168.50.72/a", "p1s"
			return s
		}(),
		"go2rtc url only":     func() printerSpec { s := rest; s.Go2RTCURL = "http://127.0.0.1:1984"; return s }(),
		"bad video url":       func() printerSpec { s := rest; s.VideoRTSPURL = "http://192.168.50.72/a"; return s }(),
		"video on fake":       {Type: "fake", LocalRef: "sim", VideoRTSPURL: "rtsp://192.168.50.72/a"},
		"go2rtc on bambu_ha":  {Type: "bambu_ha", LocalRef: "lab", HAURL: "http://127.0.0.1:1", HAToken: "fixture", EntityPrefix: "lab", RTSPURL: "rtsp://localhost:554", Go2RTCSource: "x"},
		"serial in local_ref": func() printerSpec { s := direct; s.LocalRef = "p" + testSerial; return s }(),
	} {
		_, err := buildAdapters([]printerSpec{sp}, dir)
		if err == nil {
			t.Errorf("%s accepted", name)
			continue
		}
		for _, secret := range []string{testSerial, testAccess, testAPIKey, "192.168.50.50", "192.168.50.71"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error leaks %q: %v", name, secret, err)
			}
		}
	}
}

func TestDirectAdaptersFileDecodesStrictly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "adapters.json")
	ok := `{"printers":[{"type":"bambu_direct","local_ref":"p1s","host":"192.168.50.50","serial":"` + testSerial + `","access_code":"` + testAccess + `","actions_enabled":true,"go2rtc_source":"p1s"},` +
		`{"type":"moonraker","local_ref":"voron","base_url":"http://192.168.50.70:7125","api_key":"` + testAPIKey + `","show_task_name":true,"video_rtsp_url":"rtsp://192.168.50.72/a"}]}`
	if err := os.WriteFile(path, []byte(ok), 0o600); err != nil {
		t.Fatal(err)
	}
	lc, err := loadLocalConfig(path)
	if err != nil || len(lc.Printers) != 2 || lc.Printers[0].Serial != testSerial || lc.Printers[1].VideoRTSPURL == "" {
		t.Fatal(lc, err)
	}
	if _, err := buildAdapters(lc.Printers, dir); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(ok, `"serial"`, `"serial_number"`, 1),
		strings.Replace(ok, `"actions_enabled":true`, `"actions_enabled":false,"actions_enabled":true`, 1),
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadLocalConfig(path); err == nil {
			t.Fatal("unknown or duplicate field accepted")
		}
	}
}

// [B8] one physical printer cannot be configured twice (blink cooldown/mutex bypass).
func TestBuildRejectsDuplicatePhysicalPrinter(t *testing.T) {
	direct := printerSpec{Type: "bambu_direct", LocalRef: "p1s", Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess}
	rest := printerSpec{Type: "moonraker", LocalRef: "voron", BaseURL: "http://192.168.50.70:7125", APIKey: testAPIKey}
	for name, pair := range map[string][2]printerSpec{
		"same serial": {direct, func() printerSpec { s := direct; s.LocalRef, s.Host = "p1s2", "192.168.50.51"; return s }()},
		"serial case": {direct, func() printerSpec {
			s := direct
			s.LocalRef, s.Host, s.Serial = "p1s2", "192.168.50.51", strings.ToLower(testSerial)
			return s
		}()},
		"same host": {direct, func() printerSpec { s := direct; s.LocalRef, s.Serial = "p1s2", "03919A311200456"; return s }()},
		"same host via port": {direct, func() printerSpec {
			s := direct
			s.LocalRef, s.Serial, s.Host = "p1s2", "03919A311200456", "192.168.50.50:8883"
			return s
		}()},
		"bambu_ha + direct": {{Type: "bambu_ha", LocalRef: "lab", HAURL: "http://127.0.0.1:1", HAToken: "fixture", EntityPrefix: "lab", RTSPURL: "rtsps://192.168.50.50:322/streaming/live/1"}, direct},
		"same base url":     {rest, func() printerSpec { s := rest; s.LocalRef = "voron2"; return s }()},
		"base url variant": {rest, func() printerSpec {
			s := rest
			s.LocalRef, s.Type, s.BaseURL = "voron2", "octoprint", "HTTP://192.168.50.70:7125/octo/"
			return s
		}()},
		"default port": {func() printerSpec { s := rest; s.BaseURL = "http://192.168.50.70"; return s }(), func() printerSpec { s := rest; s.LocalRef, s.BaseURL = "v2", "http://192.168.50.70:80"; return s }()},
	} {
		if _, err := buildAdapters([]printerSpec{pair[0], pair[1]}, t.TempDir()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// [C2] fields of another adapter type are refused instead of silently ignored.
func TestBuildRejectsForeignFields(t *testing.T) {
	direct := printerSpec{Type: "bambu_direct", LocalRef: "p1s", Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess}
	rest := printerSpec{Type: "prusalink", LocalRef: "mk4", BaseURL: "http://192.168.50.71", APIKey: testAPIKey}
	for name, sp := range map[string]printerSpec{
		"api_key on bambu":  func() printerSpec { s := direct; s.APIKey = testAPIKey; return s }(),
		"base_url on bambu": func() printerSpec { s := direct; s.BaseURL = "http://192.168.50.50"; return s }(),
		"ha_token on bambu": func() printerSpec { s := direct; s.HAToken = "x"; return s }(),
		"vendor on bambu":   func() printerSpec { s := direct; s.Vendor = "prusa"; return s }(),
		"rtsp + go2rtc on bambu": func() printerSpec {
			s := direct
			s.RTSPURL, s.Go2RTCSource = "rtsps://192.168.50.50:322/x", "p1s"
			return s
		}(),
		"access_code on rest":   func() printerSpec { s := rest; s.AccessCode = testAccess; return s }(),
		"serial on rest":        func() printerSpec { s := rest; s.Serial = testSerial; return s }(),
		"host on rest":          func() printerSpec { s := rest; s.Host = "192.168.50.71"; return s }(),
		"rtsp + go2rtc on rest": func() printerSpec { s := rest; s.RTSPURL, s.Go2RTCSource = "rtsp://192.168.50.72/a", "mk4"; return s }(),
		"api_key on go2rtc":     {Type: "go2rtc", LocalRef: "h2s", Vendor: "bambu", Source: "h2s", APIKey: testAPIKey},
		"serial on rtspgeneric": {Type: "rtspgeneric", LocalRef: "cam", Vendor: "bambu", RTSPURL: "rtsp://192.168.50.72/a", Serial: testSerial},
	} {
		if _, err := buildAdapters([]printerSpec{sp}, t.TempDir()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// [B7] startup errors name the entry index, never the raw local_ref.
func TestBuildErrorsDoNotEchoLocalRef(t *testing.T) {
	sp := printerSpec{Type: "bambu_direct", LocalRef: testAccess, Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess}
	for _, specs := range [][]printerSpec{{sp}, {{Type: "fake", LocalRef: testAccess}, {Type: "fake", LocalRef: testAccess}}} {
		_, err := buildAdapters(specs, t.TempDir())
		if err == nil || strings.Contains(err.Error(), testAccess) || !strings.Contains(err.Error(), "printers[") {
			t.Fatalf("%v", err)
		}
	}
}

type closeCounter struct {
	adapter.PrinterAdapter
	n *int
}

func (c closeCounter) Close() error { *c.n++; return nil }

// [B9] shutdown closes every adapter that holds resources.
func TestCloseAdapters(t *testing.T) {
	n := 0
	ads, err := buildAdapters([]printerSpec{{Type: "fake", LocalRef: "sim"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	closeAdapters(append(ads, closeCounter{ads[0], &n}, closeCounter{ads[0], &n}))
	if n != 2 {
		t.Fatal(n)
	}
}

// [B8] a mixed bambu_ha + bambu_direct config cannot enable actions on both.
func TestMixedBambuActionsRejected(t *testing.T) {
	ha := printerSpec{Type: "bambu_ha", LocalRef: "lab", HAURL: "http://127.0.0.1:1", HAToken: "fixture", EntityPrefix: "lab", RTSPURL: "rtsp://localhost:554", ActionsEnabled: true}
	direct := printerSpec{Type: "bambu_direct", LocalRef: "p1s", Host: "192.168.50.50", Serial: testSerial, AccessCode: testAccess, ActionsEnabled: true}
	_, err := buildAdapters([]printerSpec{ha, direct}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "disable actions_enabled on bambu_ha") {
		t.Fatalf("both blink budgets accepted: %v", err)
	}
	for _, pair := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		h, d := ha, direct
		h.ActionsEnabled, d.ActionsEnabled = pair[0], pair[1]
		if _, err := buildAdapters([]printerSpec{h, d}, t.TempDir()); err != nil {
			t.Fatalf("%v: %v", pair, err)
		}
	}
}
