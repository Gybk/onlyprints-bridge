package moonraker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

var apiKey = strings.Repeat("x", 24)

type printer struct {
	body  atomic.Value
	key   atomic.Value
	calls atomic.Int32
	srv   *httptest.Server
}

func newPrinter(t *testing.T, body string) *printer {
	t.Helper()
	p := &printer{}
	p.body.Store(body)
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		p.key.Store(r.Header.Get("X-Api-Key"))
		if r.URL.Path != "/printer/objects/query" || r.URL.RawQuery != "print_stats&display_status&extruder&heater_bed&virtual_sdcard" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, p.body.Load().(string))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func status(ps, extra string) string {
	return `{"result":{"eventtime":1,"status":{"print_stats":` + ps + `,"display_status":{"progress":0.25},"extruder":{"temperature":214.96,"target":215},"heater_bed":{"temperature":59.94,"target":60},"virtual_sdcard":{"progress":0.24}` + extra + `}}}`
}

func newAdapter(t *testing.T, base string, show bool) *Adapter {
	t.Helper()
	a, err := New(Config{LocalRef: "voron", Model: "Voron 2.4", BaseURL: base, APIKey: apiKey, ShowTaskName: show})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	for name, c := range map[string]Config{
		"public host": {LocalRef: "v", BaseURL: "http://8.8.8.8:7125"},
		"userinfo":    {LocalRef: "v", BaseURL: "http://u:" + apiKey + "@10.0.0.5"},
		"scheme":      {LocalRef: "v", BaseURL: "ws://10.0.0.5"},
		"query":       {LocalRef: "v", BaseURL: "http://10.0.0.5/?x=1"},
		"bad ref":     {LocalRef: "a/b", BaseURL: "http://10.0.0.5"},
		"secret ref":  {LocalRef: apiKey, BaseURL: "http://10.0.0.5", APIKey: apiKey},
		"bad vendor":  {LocalRef: "v", Vendor: "Bad Vendor!", BaseURL: "http://10.0.0.5"},
	} {
		_, err := New(c)
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), "10.0.0.5") {
			t.Errorf("%s: error leaks config: %v", name, err)
		}
	}
}

func TestTelemetryMapping(t *testing.T) {
	p := newPrinter(t, status(`{"state":"printing","filename":"jobs/secret dir/benchy.gcode","print_duration":600,"info":{"current_layer":12,"total_layer":48}}`, ""))
	a := newAdapter(t, p.srv.URL, false)
	tel, err := a.Telemetry(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tel.Status != "printing" || !tel.Online || *tel.Progress != 25 || *tel.Layer != 12 || *tel.TotalLayers != 48 ||
		*tel.NozzleTemp != 215 || *tel.NozzleTarget != 215 || *tel.BedTemp != 59.9 || *tel.BedTarget != 60 || *tel.RemainingMin != 30 || tel.LocalRef != "voron" {
		t.Fatalf("%+v", tel)
	}
	if tel.TaskName != "" {
		t.Fatal("task name must be opt-in")
	}
	if p.key.Load() != apiKey {
		t.Fatal("api key not sent")
	}
	a = newAdapter(t, p.srv.URL, true)
	if tel, _ = a.Telemetry(context.Background()); tel.TaskName != "benchy.gcode" {
		t.Fatalf("task name %q", tel.TaskName)
	}
}

func TestStateTableAndBounds(t *testing.T) {
	for in, want := range map[string]string{"printing": "printing", "paused": "paused", "complete": "finished", "error": "failed", "cancelled": "failed", "standby": "idle", "weird": "unknown"} {
		p := newPrinter(t, status(`{"state":"`+in+`","print_duration":0}`, ""))
		tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
		if err != nil || tel.Status != want {
			t.Errorf("%s -> %v %v", in, tel, err)
		}
	}
	p := newPrinter(t, `{"result":{"status":{"print_stats":{"state":"printing","print_duration":-5,"info":{"current_layer":-1}},"display_status":{"progress":7},"extruder":{"temperature":1e308,"target":-400},"heater_bed":{"temperature":null}}}}`)
	tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil || tel.Progress != nil || tel.Layer != nil || tel.NozzleTemp != nil || tel.NozzleTarget != nil || tel.BedTemp != nil || tel.RemainingMin != nil {
		t.Fatalf("out-of-range values accepted: %+v %v", tel, err)
	}
	p.body.Store(`{"result":`)
	if _, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); !errors.Is(err, lan.ErrUnavailable) {
		t.Fatal("malformed JSON accepted", err)
	}
}

func TestRedirectDoesNotLeakKey(t *testing.T) {
	var leaked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Add(1)
		}
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.String(), http.StatusFound)
	}))
	defer srv.Close()
	_, err := newAdapter(t, srv.URL, false).Telemetry(context.Background())
	if err == nil || leaked.Load() != 0 || strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("redirect followed or error leaks", err, leaked.Load())
	}
}

func TestActionsFailClosedAndNoLeak(t *testing.T) {
	p := newPrinter(t, status(`{"state":"printing","print_duration":1}`, ""))
	a := newAdapter(t, p.srv.URL, true)
	before := p.calls.Load()
	for _, act := range []string{bridgev1.ActionBlink, "gcode", "pause", "cancel"} {
		r, err := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: act, Params: json.RawMessage(`{"script":"G28"}`)})
		if err != nil || r.Status != "rejected" || r.Restored {
			t.Fatal(act, r, err)
		}
	}
	if p.calls.Load() != before {
		t.Fatal("action reached the printer")
	}
	if _, err := a.VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal("telemetry-only adapter must not offer video")
	}
	tel, _ := a.Telemetry(context.Background())
	raw, _ := json.Marshal(tel)
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("adapter", "a", a)
	all := string(raw) + logs.String() + fmt.Sprintf("%v %+v %s %s %s %v", a, a, a.Vendor(), a.Model(), a.LocalRef(), a.Capabilities())
	for _, secret := range []string{apiKey, "127.0.0.1", p.srv.URL} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q in %s", secret, all)
		}
	}
}

// [C4] ETA only for an active print.
func TestETAOnlyWhilePrinting(t *testing.T) {
	for _, state := range []string{"paused", "complete", "standby", "error"} {
		p := newPrinter(t, status(`{"state":"`+state+`","print_duration":600}`, ""))
		if tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); err != nil || tel.RemainingMin != nil {
			t.Fatalf("%s: ETA published %+v %v", state, tel, err)
		}
	}
}
