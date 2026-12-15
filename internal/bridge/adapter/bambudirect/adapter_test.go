package bambudirect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const (
	serial = "01P00A391800123"
	access = "a1B2c3D4"
)

func selfSigned(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: serial},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// broker is a local TLS MQTT 3.1.1 mock of a Bambu printer in LAN mode.
type broker struct {
	t        *testing.T
	ln       net.Listener
	cert     atomic.Pointer[tls.Certificate]
	report   atomic.Pointer[[]byte] // answered to pushall; nil = silent
	connects atomic.Int32
	pushalls atomic.Int32
	confirm  atomic.Bool            // answer ledctrl with a lights_report
	noAck    atomic.Bool            // send the lights_report but no ledctrl ack
	wrongAck atomic.Bool            // ack a different sequence_id
	light    atomic.Pointer[string] // last light set by ledctrl
	pubacks  chan uint16            // PUBACK packet ids from the client
	requests chan map[string]any    // non-pushall requests
	mu       sync.Mutex
	conns    []*conn
}

func newBroker(t *testing.T) *broker {
	t.Helper()
	b := &broker{t: t, requests: make(chan map[string]any, 64), pubacks: make(chan uint16, 8)}
	b.confirm.Store(true)
	b.cert.Store(selfSigned(t))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return b.cert.Load(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	b.ln = ln
	t.Cleanup(func() { ln.Close(); b.drop() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.serve(c)
		}
	}()
	return b
}

func (b *broker) setReport(s string) { v := []byte(s); b.report.Store(&v) }

func (b *broker) drop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		c.c.Close()
	}
	b.conns = nil
}

func (b *broker) send(payload string) {
	b.sendRaw(publishPacket("device/"+serial+"/report", []byte(payload)))
}

func (b *broker) sendRaw(pkt []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_ = c.write(pkt)
	}
}

// publishWith builds a PUBLISH with explicit flags (retain/QoS) and packet id.
func publishWith(flags byte, id uint16, payload string) []byte {
	body := appendString(nil, "device/"+serial+"/report")
	if (flags>>1)&3 > 0 {
		body = binary.BigEndian.AppendUint16(body, id)
	}
	return frame(pktPublish<<4|flags, append(body, payload...))
}

func lightsReport(mode string) []byte {
	return []byte(`{"print":{"lights_report":[{"node":"chamber_light","mode":"` + mode + `"}]}}`)
}

func (b *broker) serve(nc net.Conn) {
	defer nc.Close()
	c := newConn(nc)
	p, err := readPacket(c.r)
	if err != nil || p.typ != pktConnect {
		return
	}
	b.connects.Add(1)
	body := p.body[10:] // "MQTT", level, flags, keepalive
	var fields []string
	for len(body) >= 2 {
		n := int(binary.BigEndian.Uint16(body))
		fields = append(fields, string(body[2:2+n]))
		body = body[2+n:]
	}
	if len(fields) != 3 || fields[1] != "bblp" || fields[2] != access {
		_ = c.write([]byte{pktConnack << 4, 2, 0, 5})
		return
	}
	_ = c.write([]byte{pktConnack << 4, 2, 0, 0})
	if p, err = readPacket(c.r); err != nil || p.typ != pktSubscribe {
		return
	}
	topic := string(p.body[4 : 4+int(binary.BigEndian.Uint16(p.body[2:]))])
	if topic != "device/"+serial+"/report" {
		_ = c.write([]byte{pktSuback << 4, 3, p.body[0], p.body[1], 0x80})
		return
	}
	if p.body[len(p.body)-1] != 1 {
		b.t.Errorf("SUBSCRIBE must request QoS 1")
	}
	_ = c.write([]byte{pktSuback << 4, 3, p.body[0], p.body[1], 1})
	b.mu.Lock()
	b.conns = append(b.conns, c)
	b.mu.Unlock()
	for {
		p, err := readPacket(c.r)
		if err != nil {
			return
		}
		switch p.typ {
		case pktPingreq:
			_ = c.write([]byte{pktPingresp << 4, 0})
		case pktPuback:
			b.pubacks <- binary.BigEndian.Uint16(p.body)
		case pktPublish:
			topic, payload, _, _, err := parsePublish(p)
			if err != nil || topic != "device/"+serial+"/request" {
				b.t.Errorf("publish to unexpected topic %q", topic)
				continue
			}
			var m map[string]any
			if json.Unmarshal(payload, &m) != nil {
				b.t.Errorf("invalid request %s", payload)
				continue
			}
			if push, ok := m["pushing"].(map[string]any); ok && push["command"] == "pushall" {
				b.pushalls.Add(1)
				if r := b.report.Load(); r != nil {
					_ = c.write(publishPacket("device/"+serial+"/report", *r))
					if l := b.light.Load(); l != nil {
						_ = c.write(publishPacket("device/"+serial+"/report", lightsReport(*l)))
					}
				}
				continue
			}
			if sys, ok := m["system"].(map[string]any); ok && sys["command"] == "ledctrl" && b.confirm.Load() {
				mode, _ := sys["led_mode"].(string)
				b.light.Store(&mode)
				seq := sys["sequence_id"]
				if b.wrongAck.Load() {
					seq = "999999"
				}
				ack, _ := json.Marshal(map[string]any{"system": map[string]any{"command": "ledctrl", "sequence_id": seq, "result": "success"}})
				if !b.noAck.Load() {
					_ = c.write(publishPacket("device/"+serial+"/report", ack))
				}
				_ = c.write(publishPacket("device/"+serial+"/report", lightsReport(mode)))
			}
			b.requests <- m
		}
	}
}

func (b *broker) port() string { _, p, _ := net.SplitHostPort(b.ln.Addr().String()); return p }

type fixture struct {
	dir  string
	pins *rtspgeneric.FilePinStore
	b    *broker
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	pins, err := rtspgeneric.NewFilePinStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{dir: dir, pins: pins, b: newBroker(t)}
}

func (f *fixture) adapter(t *testing.T, mut func(*Config)) *Adapter {
	t.Helper()
	c := Config{LocalRef: "p1s", Model: "P1S", Host: "127.0.0.1:" + f.b.port(), Serial: serial, AccessCode: access, StateDir: f.dir, Pins: f.pins}
	if mut != nil {
		mut(&c)
	}
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	a.refreshWait, a.confirmWait = 300*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { a.Close() })
	return a
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timeout: " + what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func report(gcode string, stg int, light string) string {
	lights := ""
	if light != "" {
		lights = `,"lights_report":[{"node":"chamber_light","mode":"` + light + `"},{"node":"work_light","mode":"flashing"}]`
	}
	return fmt.Sprintf(`{"print":{"command":"push_status","gcode_state":"%s","stg_cur":%d,"mc_percent":42,"layer_num":12,"total_layer_num":180,"mc_remaining_time":95,`+
		`"nozzle_temper":219.97,"nozzle_target_temper":220,"bed_temper":"54.9","bed_target_temper":55,"chamber_temper":31,`+
		`"subtask_name":"Benchy %s","gcode_file":"/data/Metadata/plate_1.gcode","sn":"%s","ip":"192.168.50.50"%s}}`, gcode, stg, serial, serial, lights)
}

func telemetry(t *testing.T, a *Adapter) *bridgev1.TelemetryV1 {
	t.Helper()
	var tel *bridgev1.TelemetryV1
	eventually(t, "telemetry", func() bool {
		var err error
		tel, err = a.Telemetry(context.Background())
		return err == nil
	})
	return tel
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	f := newFixture(t)
	base := Config{LocalRef: "p1s", Host: "192.168.50.50", Serial: serial, AccessCode: access, StateDir: f.dir, Pins: f.pins}
	for name, mut := range map[string]func(*Config){
		"empty host":     func(c *Config) { c.Host = "" },
		"scheme":         func(c *Config) { c.Host = "mqtts://192.168.50.50" },
		"userinfo":       func(c *Config) { c.Host = "bblp:" + access + "@192.168.50.50" },
		"path":           func(c *Config) { c.Host = "192.168.50.50/x" },
		"public ip":      func(c *Config) { c.Host = "8.8.8.8" },
		"bad serial":     func(c *Config) { c.Serial = "../#" },
		"topic wildcard": func(c *Config) { c.Serial = "AB+CDEFGH" },
		"bad access":     func(c *Config) { c.AccessCode = "short" },
		"serial in ref":  func(c *Config) { c.LocalRef = "x" + serial[:14] + "x"; c.Serial = serial[:14] + "x" },
		"relative state": func(c *Config) { c.StateDir = "state" },
		"no pins":        func(c *Config) { c.Pins = nil },
		"bad rtsp":       func(c *Config) { c.RTSPURL = "http://192.168.50.50/" },
	} {
		c := base
		mut(&c)
		_, err := New(c)
		if err == nil {
			t.Errorf("%s accepted", name)
			continue
		}
		for _, s := range []string{serial, access, "192.168.50.50"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error leaks %q", name, s)
			}
		}
	}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
}

func TestVideoSource(t *testing.T) {
	f := newFixture(t)
	p1s := f.adapter(t, nil)
	if _, err := p1s.VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) || len(p1s.Capabilities()) != 2 {
		t.Fatal("P1S has no RTSPS camera", err)
	}
	cam := newBroker(t) // TLS handshake endpoint standing in for the RTSPS camera
	camURL := (&url.URL{Scheme: "rtsps", User: url.UserPassword("bblp", access), Host: cam.ln.Addr().String(), Path: "/streaming/live/1"}).String()
	x1 := f.adapter(t, func(c *Config) { c.LocalRef, c.Model, c.RTSPURL = "x1c", "X1C", camURL })
	src, err := x1.VideoSource(context.Background())
	if err != nil || src.TLSConfig == nil || src.Container != adapter.ContainerRTSP || x1.Capabilities()[2] != "video_h264" {
		t.Fatal(src, err)
	}
	if pin, ok, _ := f.pins.Get("x1c"); !ok || pin == "" {
		t.Fatal("camera SPKI not pinned")
	}
	h2s, err := New(Config{LocalRef: "h2s", Model: "H2S", Host: "192.168.50.50", Serial: serial, AccessCode: access, StateDir: f.dir, Pins: f.pins})
	if err != nil || h2s.Camera() == nil {
		t.Fatal("H2S default RTSPS camera missing", err)
	}
}

func TestTelemetryMappingAndDeltas(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, nil)
	tel := telemetry(t, a)
	if f.b.connects.Load() != 1 || f.b.pushalls.Load() != 1 {
		t.Fatal("expected one CONNECT and a pushall")
	}
	if tel.Status != "printing" || !tel.Online || tel.Stage != "printing" || *tel.Progress != 42 || *tel.Layer != 12 || *tel.TotalLayers != 180 ||
		*tel.RemainingMin != 95 || *tel.NozzleTemp != 220 || *tel.NozzleTarget != 220 || *tel.BedTemp != 54.9 || *tel.BedTarget != 55 || *tel.ChamberTemp != 31 {
		t.Fatalf("%+v", tel)
	}
	if tel.TaskName != "" {
		t.Fatal("task name must be opt-in")
	}
	// P1/A1 send deltas only: missing keys keep, invalid values clear.
	f.b.send(`{"print":{"mc_percent":150,"nozzle_temper":"NaN","layer_num":13}}`)
	eventually(t, "delta", func() bool {
		tel, _ = a.Telemetry(context.Background())
		return tel != nil && tel.Layer != nil && *tel.Layer == 13
	})
	if tel.Progress != nil || tel.NozzleTemp != nil || tel.Status != "printing" || *tel.BedTemp != 54.9 {
		t.Fatalf("delta merge wrong: %+v", tel)
	}
	for gcode, want := range map[string]string{"PAUSE": "paused", "FINISH": "finished", "FAILED": "failed", "IDLE": "idle", "PREPARE": "idle", "SLICING": "unknown"} {
		if got := mapStatus(gcode); got != want {
			t.Errorf("%s -> %s", gcode, got)
		}
	}

	shown := f.adapter(t, func(c *Config) { c.ShowTaskName = true })
	tel = telemetry(t, shown)
	if !strings.HasPrefix(tel.TaskName, "Benchy") {
		t.Fatalf("task name %q", tel.TaskName)
	}
	raw, _ := json.Marshal(tel)
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("adapter", "a", shown, "cfg_ref", shown.LocalRef())
	all := string(raw) + logs.String() + fmt.Sprintf("%v %+v %s %s %v", shown, shown, shown.Vendor(), shown.Model(), shown.Capabilities())
	for _, secret := range []string{serial, access, "127.0.0.1", "192.168.50.50", f.b.port()} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q in %s", secret, all)
		}
	}
}

func TestWrongAccessCodeFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, func(c *Config) { c.AccessCode = "zzzzzzzz" })
	eventually(t, "connect attempt", func() bool { _, _ = a.Telemetry(context.Background()); return f.b.connects.Load() > 0 })
	_, err := a.Telemetry(context.Background())
	if err == nil || strings.Contains(err.Error(), "zzzzzzzz") {
		t.Fatal("rejected CONNECT must not yield telemetry", err)
	}
}

func TestTOFUPinAndKeyChangeFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, nil)
	telemetry(t, a)
	pinned, ok, _ := f.pins.Get(a.pinKey)
	if !ok || len(pinned) != 64 {
		t.Fatal("MQTT SPKI not pinned on first use")
	}
	if fi, err := os.Stat(filepath.Join(f.dir, "spki_pins.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("pin file must be 0600")
	}
	// The printer key changes (MITM or factory reset) and the session drops.
	f.b.cert.Store(selfSigned(t))
	before := f.b.connects.Load()
	f.b.drop()
	eventually(t, "mismatch", func() bool { _, err := a.Telemetry(context.Background()); return errors.Is(err, ErrSPKIMismatch) })
	if _, err := a.Telemetry(context.Background()); !errors.Is(err, adapter.ErrConfirmationRequired) {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // longer than the reconnect backoff
	if f.b.connects.Load() != before {
		t.Fatal("access code sent to a peer with an unpinned key")
	}
	if pin, _, _ := f.pins.Get(a.pinKey); pin != pinned {
		t.Fatal("mismatch silently re-pinned")
	}
	if r, _ := a.ExecuteAction(context.Background(), blinkReq()); r.Status != "rejected" {
		t.Fatal("blink on unpinned link")
	}
	pending := a.PendingSPKI()
	if pending == "" || pending == pinned {
		t.Fatal("observed key not exposed for local confirmation")
	}
	if err := a.ConfirmSPKI(strings.Repeat("ab", 32)); err == nil {
		t.Fatal("confirmed a key other than the pending one")
	}
	if err := a.ConfirmSPKI(pending); err != nil {
		t.Fatal(err)
	}
	telemetry(t, a)
}

func blinkReq() adapter.ActionRequest {
	return adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":1,"step_ms":250}`)}
}

func noRequests(t *testing.T, b *broker) {
	t.Helper()
	select {
	case m := <-b.requests:
		t.Fatalf("command reached the printer: %v", m)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestBlinkFailsClosed(t *testing.T) {
	cases := []struct {
		name, report, want string
		mut                func(*Config)
		act                func(*Adapter)
		req                adapter.ActionRequest
	}{
		{name: "actions disabled", report: report("RUNNING", 0, "off"), want: "disabled", mut: func(c *Config) { c.ActionsEnabled = false }},
		{name: "kill switch", report: report("RUNNING", 0, "off"), want: "disabled", act: func(a *Adapter) { a.DisableActions(true) }},
		{name: "kill file", report: report("RUNNING", 0, "off"), want: "disabled", act: func(a *Adapter) {
			_ = os.WriteFile(filepath.Join(a.cfg.StateDir, "actions.disabled"), nil, 0o600)
		}},
		{name: "unknown light", report: report("RUNNING", 0, ""), want: "state_unknown"},
		{name: "flashing light", report: strings.Replace(report("RUNNING", 0, "on"), `"chamber_light","mode":"on"`, `"chamber_light","mode":"flashing"`, 1), want: "state_unknown"},
		{name: "malformed lights", report: strings.Replace(report("RUNNING", 0, "on"), `"lights_report":[`, `"lights_report":"x","_":[`, 1), want: "state_unknown"},
		{name: "lidar calibration", report: report("RUNNING", 12, "off"), want: "stage_denied"},
		{name: "bed scanning", report: report("RUNNING", 9, "off"), want: "stage_denied"},
		{name: "prepare", report: report("PREPARE", 13, "off"), want: "stage_denied"},
		{name: "failed", report: report("FAILED", 0, "off"), want: "stage_denied"},
		{name: "unknown stage", report: report("RUNNING", 77, "off"), want: "stage_denied"},
		{name: "gcode action", report: report("RUNNING", 0, "off"), want: "action_not_allowed", req: adapter.ActionRequest{Action: "gcode_line", Params: json.RawMessage(`{"line":"G28"}`)}},
		{name: "pause action", report: report("RUNNING", 0, "off"), want: "action_not_allowed", req: adapter.ActionRequest{Action: "pause"}},
		{name: "too many cycles", report: report("RUNNING", 0, "off"), want: "invalid_params", req: adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":4,"step_ms":250}`)}},
		{name: "long step", report: report("RUNNING", 0, "off"), want: "invalid_params", req: adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":1,"step_ms":5000}`)}},
		{name: "extra param", report: report("RUNNING", 0, "off"), want: "invalid_params", req: adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":1,"step_ms":250,"node":"x"}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.b.setReport(tc.report)
			a := f.adapter(t, func(c *Config) {
				c.ActionsEnabled = true
				if tc.mut != nil {
					tc.mut(c)
				}
			})
			telemetry(t, a)
			if tc.act != nil {
				tc.act(a)
			}
			req := tc.req
			if req.Action == "" {
				req = blinkReq()
			}
			r, err := a.ExecuteAction(context.Background(), req)
			if err != nil || r.Status != "rejected" || r.Code != tc.want || r.Restored {
				t.Fatalf("%+v %v", r, err)
			}
			noRequests(t, f.b)
		})
	}
}

func TestBlinkStaleTelemetryRejected(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	f.b.report.Store(nil) // printer stops answering pushall
	a.skew.Store(int64(40 * time.Second))
	a.st.Lock()
	a.lastPushall = time.Time{}
	a.st.Unlock()
	r, err := a.ExecuteAction(context.Background(), blinkReq())
	if err != nil || r.Code != "state_unknown" {
		t.Fatalf("%+v %v", r, err)
	}
	eventually(t, "refresh pushall", func() bool { return f.b.pushalls.Load() == 2 })
	noRequests(t, f.b)
}

func ledcmd(t *testing.T, m map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(m)
	var c ledCommand
	if err := bridgev1.DecodeStrict(raw, &c); err != nil {
		t.Fatalf("unexpected command %s: %v", raw, err)
	}
	s := c.System
	if s.Command != "ledctrl" || s.LedNode != "chamber_light" || s.LedOnTime != 500 || s.LedOffTime != 500 || s.LoopTimes != 1 || s.IntervalTime != 1000 || s.SequenceID == "" {
		t.Fatalf("bad ledctrl %s", raw)
	}
	return s.LedMode
}

func TestBlinkCompletesAndRestores(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("PAUSE", 16, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	r, err := a.ExecuteAction(context.Background(), blinkReq())
	if err != nil || r.Status != "completed" || r.Code != "ok" || r.PriorState != "off" || !r.Restored {
		t.Fatalf("%+v %v", r, err)
	}
	var modes []string
	for range 3 {
		modes = append(modes, ledcmd(t, <-f.b.requests))
	}
	if strings.Join(modes, ",") != "on,off,off" {
		t.Fatal(modes)
	}
	noRequests(t, f.b)
	if r, _ := a.ExecuteAction(context.Background(), blinkReq()); r.Code != "rate_limit" {
		t.Fatal("cooldown not enforced", r)
	}
	noRequests(t, f.b)
}

func TestBlinkRestoresPriorStateOnCancel(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan *adapter.ActionResult)
	go func() {
		r, _ := a.ExecuteAction(ctx, adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":3,"step_ms":1000}`)})
		done <- r
	}()
	if mode := ledcmd(t, <-f.b.requests); mode != "off" {
		t.Fatal("first step must toggle away from prior state", mode)
	}
	cancel()
	r := <-done
	if r.Status != "rejected" || r.PriorState != "on" || !r.Restored {
		t.Fatalf("%+v", r)
	}
	if mode := ledcmd(t, <-f.b.requests); mode != "on" {
		t.Fatal("prior state not restored", mode)
	}
	noRequests(t, f.b)
}

func TestMQTTCodec(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 300)
	p, err := readPacket(bufio.NewReader(bytes.NewReader(publishPacket("a/b", big))))
	if err != nil {
		t.Fatal(err)
	}
	topic, payload, qos, _, err := parsePublish(p)
	if err != nil || topic != "a/b" || !bytes.Equal(payload, big) || qos != 0 {
		t.Fatal(topic, err)
	}
	for _, bad := range [][]byte{{0x30, 0xff, 0xff, 0xff, 0xff, 0x01}, {0x30, 0x80, 0x80, 0x80, 0x01}, {0x30, 3, 0, 9, 'a'}, {0x36, 2, 0, 0}} {
		p, err := readPacket(bufio.NewReader(bytes.NewReader(bad)))
		if err == nil {
			_, _, _, _, err = parsePublish(p)
		}
		if err == nil {
			t.Fatalf("malformed packet %x accepted", bad)
		}
	}
}

func TestSilentMQTTExpiresPrinting(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, nil)
	if tel := telemetry(t, a); !tel.Online || tel.Status != "printing" {
		t.Fatal(tel)
	}
	a.skew.Store(int64(31 * time.Second))
	f.b.report.Store(nil)
	f.b.send(`{"print":{"mc_percent":45}}`)
	eventually(t, "delta", func() bool { a.st.Lock(); defer a.st.Unlock(); return a.state.percent != nil && *a.state.percent == 45 })
	if tel, err := a.Telemetry(t.Context()); err != nil || tel.Online || tel.Status != "unknown" {
		t.Fatalf("stale printing: %+v %v", tel, err)
	}
}

func TestFailedHandshakeDoesNotPin(t *testing.T) {
	f := newFixture(t)
	a := f.adapter(t, nil)
	cfg, addr, pins, key := a.tlsConfig(), a.addr, f.pins, a.pinKey
	cfg.MinVersion = tls.VersionTLS13
	verify := cfg.VerifyConnection
	abort := errors.New("abort after pin check")
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		return abort
	}
	if c, err := tls.Dial("tcp", addr, cfg); !errors.Is(err, abort) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("handshake did not reach pin check: %v", err)
	}
	if _, ok, err := pins.Get(key); err != nil || ok {
		t.Fatalf("failed handshake pinned: %v %v", ok, err)
	}
}
