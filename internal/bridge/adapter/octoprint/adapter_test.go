package octoprint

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

const apiKey = "OCTOKEYsecret777"

type printer struct {
	job, printer atomic.Value
	printerCode  atomic.Int32
	calls        atomic.Int32
	srv          *httptest.Server
}

func newPrinter(t *testing.T, state string) *printer {
	t.Helper()
	p := &printer{}
	p.setState(state)
	p.printer.Store(`{"temperature":{"tool0":{"actual":209.96,"target":210},"bed":{"actual":55.1,"target":55}},"state":{"text":"Printing"}}`)
	p.printerCode.Store(200)
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		if r.Header.Get("X-Api-Key") != apiKey {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/job":
			fmt.Fprint(w, p.job.Load().(string))
		case "/api/printer":
			w.WriteHeader(int(p.printerCode.Load()))
			fmt.Fprint(w, p.printer.Load().(string))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *printer) setState(state string) {
	p.job.Store(`{"job":{"file":{"name":"secret/dir/benchy.gcode","path":"secret/dir/benchy.gcode"}},"progress":{"completion":63.7,"printTimeLeft":905,"printTime":1500},"state":"` + state + `"}`)
}

func newAdapter(t *testing.T, base string, show bool) *Adapter {
	t.Helper()
	a, err := New(Config{LocalRef: "ender", Model: "Ender-3 V2", BaseURL: base, APIKey: apiKey, ShowTaskName: show})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	for name, c := range map[string]Config{
		"public": {LocalRef: "o", BaseURL: "http://93.184.216.34"},
		"creds":  {LocalRef: "o", BaseURL: "http://pi:" + apiKey + "@octopi.local"},
		"scheme": {LocalRef: "o", BaseURL: "javascript:alert(1)"},
	} {
		if _, err := New(c); err == nil || strings.Contains(err.Error(), apiKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTelemetryMapping(t *testing.T) {
	p := newPrinter(t, "Printing")
	tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tel.Status != "printing" || !tel.Online || *tel.Progress != 64 || *tel.RemainingMin != 15 || *tel.NozzleTemp != 210 ||
		*tel.NozzleTarget != 210 || *tel.BedTemp != 55.1 || *tel.BedTarget != 55 || tel.TaskName != "" {
		t.Fatalf("%+v", tel)
	}
	if tel, _ = newAdapter(t, p.srv.URL, true).Telemetry(context.Background()); tel.TaskName != "benchy.gcode" {
		t.Fatalf("task %q", tel.TaskName)
	}
	for in, want := range map[string]string{"Printing": "printing", "Printing from SD": "printing", "Paused": "paused", "Pausing": "paused",
		"Operational": "idle", "Ready": "idle", "Error": "failed", "Error: Thermal Runaway": "failed", "Cancelling": "failed", "Offline": "offline", "Connecting": "unknown"} {
		p.setState(in)
		if tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); err != nil || tel.Status != want {
			t.Errorf("%s -> %+v %v", in, tel, err)
		}
	}
	// Printer disconnected from OctoPrint: /api/printer answers 409.
	p.setState("Offline")
	p.printerCode.Store(http.StatusConflict)
	tel, err = newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil || tel.Online || tel.Status != "offline" || tel.NozzleTemp != nil {
		t.Fatalf("%+v %v", tel, err)
	}
	p.printerCode.Store(200)
	p.job.Store(`{"progress":{"completion":-4,"printTimeLeft":-1},"state":"Printing"}`)
	p.printer.Store(`{"temperature":{"tool0":{"actual":1e309}}}`)
	if _, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); !errors.Is(err, lan.ErrUnavailable) {
		t.Fatal("invalid JSON number accepted", err)
	}
	p.printer.Store(`{"temperature":{"tool0":{"actual":-999,"target":9000}}}`)
	tel, err = newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil || tel.Progress != nil || tel.RemainingMin != nil || tel.NozzleTemp != nil || tel.NozzleTarget != nil {
		t.Fatalf("out-of-range accepted %+v %v", tel, err)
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
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := newAdapter(t, srv.URL, false).Telemetry(context.Background())
	if err == nil || leaked.Load() != 0 || strings.Contains(err.Error(), apiKey) {
		t.Fatal("redirect followed", err, leaked.Load())
	}
}

func TestActionsFailClosedAndNoLeak(t *testing.T) {
	p := newPrinter(t, "Printing")
	a := newAdapter(t, p.srv.URL, true)
	before := p.calls.Load()
	for _, act := range []string{bridgev1.ActionBlink, "gcode", "cancel"} {
		if r, err := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: act}); err != nil || r.Status != "rejected" {
			t.Fatal(act, r, err)
		}
	}
	if p.calls.Load() != before {
		t.Fatal("action reached the printer")
	}
	if _, err := a.VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal(err)
	}
	tel, _ := a.Telemetry(context.Background())
	raw, _ := json.Marshal(tel)
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("adapter", "a", a)
	all := string(raw) + logs.String() + fmt.Sprintf("%v %+v", a, a)
	for _, secret := range []string{apiKey, "127.0.0.1", "secret/dir"} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q in %s", secret, all)
		}
	}
}

// [C4] ETA only while printing; a 409 (printer disconnected) clears all job fields.
func TestETAAndJobFieldsOnDisconnect(t *testing.T) {
	p := newPrinter(t, "Paused")
	if tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); err != nil || tel.RemainingMin != nil || tel.Progress == nil {
		t.Fatalf("paused: %+v %v", tel, err)
	}
	p.setState("Printing")
	p.printerCode.Store(http.StatusConflict)
	tel, err := newAdapter(t, p.srv.URL, true).Telemetry(context.Background())
	if err != nil || tel.Online || tel.Status != "offline" || tel.Progress != nil || tel.RemainingMin != nil || tel.TaskName != "" {
		t.Fatalf("stale job fields on 409: %+v %v", tel, err)
	}
}
