package bridgev1

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func validPrinter() PrinterInfo {
	return PrinterInfo{LocalRef: "voron", Vendor: "klipper", Model: "Voron 2.4", AdapterType: "moonraker", Name: "Desk Voron", Capabilities: []string{"telemetry"}}
}

func TestValidatePrintersAcceptsWhitelist(t *testing.T) {
	in := []PrinterInfo{
		validPrinter(),
		{LocalRef: "p1s", Vendor: "bambu", Model: "P1S", AdapterType: "bambu_direct", Capabilities: []string{"telemetry", "camera", "blink", "camera", "telemetry"}},
		{LocalRef: "cam_1", Vendor: "camera", AdapterType: "rtspgeneric", Capabilities: nil},
	}
	out, err := ValidatePrinters(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 || out[0].Name != "Desk Voron" || out[0].Model != "Voron 2.4" {
		t.Fatalf("unexpected %+v", out)
	}
	if !slices.Equal(out[1].Capabilities, []string{"blink", "camera", "telemetry"}) {
		t.Errorf("capabilities not sorted/deduplicated: %v", out[1].Capabilities)
	}
	if out[1].Name != "P1S" || out[2].Name != "cam_1" {
		t.Errorf("default names: %q %q", out[1].Name, out[2].Name)
	}
	if out[2].Capabilities == nil {
		t.Error("nil capabilities must encode as an empty list")
	}
	for _, a := range []string{"bambu_direct", "bambu_ha", "moonraker", "prusalink", "octoprint", "rtspgeneric", "go2rtc", "hybrid", "fake"} {
		p := validPrinter()
		p.AdapterType = a
		if _, err := ValidatePrinters([]PrinterInfo{p}); err != nil {
			t.Errorf("%s rejected", a)
		}
	}
}

func TestValidatePrintersRejects(t *testing.T) {
	mut := func(f func(*PrinterInfo)) []PrinterInfo {
		p := validPrinter()
		f(&p)
		return []PrinterInfo{p}
	}
	cases := map[string][]PrinterInfo{
		"empty ref":       mut(func(p *PrinterInfo) { p.LocalRef = "" }),
		"slash ref":       mut(func(p *PrinterInfo) { p.LocalRef = "a/b" }),
		"ip ref":          mut(func(p *PrinterInfo) { p.LocalRef = "192.168.1.50" }),
		"serial ref":      mut(func(p *PrinterInfo) { p.LocalRef = "01P00A123456789" }),
		"token ref":       mut(func(p *PrinterInfo) { p.LocalRef = "abcdefghijklmnopqrstuvwxyz0123" }),
		"long ref":        mut(func(p *PrinterInfo) { p.LocalRef = strings.Repeat("a", 65) }),
		"vendor upper":    mut(func(p *PrinterInfo) { p.Vendor = "Bambu" }),
		"vendor short":    mut(func(p *PrinterInfo) { p.Vendor = "b" }),
		"vendor url":      mut(func(p *PrinterInfo) { p.Vendor = "http://x" }),
		"adapter unknown": mut(func(p *PrinterInfo) { p.AdapterType = "rtsp_url" }),
		"adapter empty":   mut(func(p *PrinterInfo) { p.AdapterType = "" }),
		"capability":      mut(func(p *PrinterInfo) { p.Capabilities = []string{"gcode"} }),
		"capability raw":  mut(func(p *PrinterInfo) { p.Capabilities = []string{"video_h264"} }),
		"duplicate ref":   {validPrinter(), validPrinter()},
	}
	over := make([]PrinterInfo, MaxPrinters+1)
	for i := range over {
		over[i] = validPrinter()
		over[i].LocalRef = fmt.Sprintf("p%d", i)
	}
	cases["over cap"] = over
	if _, err := ValidatePrinters(over[:MaxPrinters]); err != nil {
		t.Fatalf("exactly %d printers rejected: %v", MaxPrinters, err)
	}
	for name, in := range cases {
		if _, err := ValidatePrinters(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestValidatePrintersStripsAddressesAndSerials(t *testing.T) {
	camera := "rtsp://" + "bblp" + ":" + "12345678" + "@" + "10.0.0.7:322/streaming"
	p := validPrinter()
	p.Model = "P1S 192.168.1.50 01P00A123456789​ " + camera
	p.Name = "Printer access_code 12345678 at [fd00::5]:7125\x07"
	out, err := ValidatePrinters([]PrinterInfo{p})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	for _, leak := range []string{"192.168", "01P00A123456789", "rtsp", "bblp", "12345678", "10.0.0.7", "fd00", "\\u0007", "access"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("leaked %q in %s", leak, raw)
		}
	}
	if out[0].Model != "P1S" || out[0].Name != "Printer" {
		t.Errorf("sanitized to %q / %q", out[0].Model, out[0].Name)
	}
	p.Model = strings.Repeat("Ж", 200)
	p.Name = ""
	out, err = ValidatePrinters([]PrinterInfo{p})
	if err != nil || len([]rune(out[0].Model)) > 80 || out[0].Name != out[0].Model {
		t.Fatalf("length bound: %v %d", err, len([]rune(out[0].Model)))
	}
}

func TestDecodePrintersStrict(t *testing.T) {
	good := `{"type":"printers","printers":[{"local_ref":"voron","vendor":"klipper","model":"V","adapter_type":"moonraker","name":"V","capabilities":["telemetry"]}]}`
	if ps, err := DecodePrinters([]byte(good)); err != nil || len(ps) != 1 {
		t.Fatalf("valid frame rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"unknown field": strings.Replace(good, `"name":"V"`, `"name":"V","host":"192.168.1.5"`, 1),
		"serial field":  strings.Replace(good, `"name":"V"`, `"name":"V","serial":"01P00A123456789"`, 1),
		"dup key":       strings.Replace(good, `"vendor":"klipper"`, `"vendor":"klipper","Vendor":"x"`, 1),
		"wrong type":    strings.Replace(good, `"printers","printers"`, `"telemetry","printers"`, 1),
		"trailing":      good + `{}`,
	} {
		if _, err := DecodePrinters([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
