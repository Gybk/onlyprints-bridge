package prusalink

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
	status   atomic.Value
	jobCalls atomic.Int32
	calls    atomic.Int32
	srv      *httptest.Server
}

func newPrinter(t *testing.T, status string) *printer {
	t.Helper()
	p := &printer{}
	p.status.Store(status)
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		if r.Header.Get("X-Api-Key") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			fmt.Fprint(w, p.status.Load().(string))
		case "/api/v1/job":
			p.jobCalls.Add(1)
			fmt.Fprint(w, `{"id":7,"state":"PRINTING","progress":42,"file":{"name":"BENCHY~1.BGC","display_name":"usb/private/benchy_0.4n.bgcode"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func printing(state string) string {
	return `{"job":{"id":7,"progress":42.4,"time_remaining":1830,"time_printing":600},"printer":{"state":"` + state + `","temp_nozzle":214.8,"target_nozzle":215,"temp_bed":59.9,"target_bed":60}}`
}

func newAdapter(t *testing.T, base string, show bool) *Adapter {
	t.Helper()
	a, err := New(Config{LocalRef: "mk4", Model: "MK4", BaseURL: base, APIKey: apiKey, ShowTaskName: show})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	for name, c := range map[string]Config{
		"public": {LocalRef: "m", BaseURL: "https://1.1.1.1"},
		"creds":  {LocalRef: "m", BaseURL: "http://maker:" + apiKey + "@192.168.1.9"},
		"scheme": {LocalRef: "m", BaseURL: "gopher://192.168.1.9"},
		"crlf":   {LocalRef: "m", BaseURL: "http://192.168.1.9", APIKey: "a\r\nX-Evil: 1"},
	} {
		if _, err := New(c); err == nil || strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), "192.168.1.9") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTelemetryMapping(t *testing.T) {
	p := newPrinter(t, printing("PRINTING"))
	tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tel.Status != "printing" || !tel.Online || *tel.Progress != 42 || *tel.RemainingMin != 31 || *tel.NozzleTemp != 214.8 ||
		*tel.NozzleTarget != 215 || *tel.BedTemp != 59.9 || *tel.BedTarget != 60 || tel.TaskName != "" {
		t.Fatalf("%+v", tel)
	}
	if p.jobCalls.Load() != 0 {
		t.Fatal("job details fetched without show_task_name")
	}
	tel, err = newAdapter(t, p.srv.URL, true).Telemetry(context.Background())
	if err != nil || tel.TaskName != "benchy_0.4n.bgcode" || p.jobCalls.Load() != 1 {
		t.Fatalf("task name %q %v", tel.TaskName, err)
	}
	for in, want := range map[string]string{"PRINTING": "printing", "PAUSED": "paused", "FINISHED": "finished", "ERROR": "failed", "STOPPED": "failed", "IDLE": "idle", "READY": "idle", "BUSY": "idle", "ATTENTION": "unknown"} {
		p.status.Store(printing(in))
		if tel, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); err != nil || tel.Status != want {
			t.Errorf("%s -> %+v %v", in, tel, err)
		}
	}
	p.status.Store(`{"job":{"progress":250,"time_remaining":-3},"printer":{"state":"PRINTING","temp_nozzle":-900,"target_bed":1e300}}`)
	tel, err = newAdapter(t, p.srv.URL, false).Telemetry(context.Background())
	if err != nil || tel.Progress != nil || tel.RemainingMin != nil || tel.NozzleTemp != nil || tel.BedTarget != nil {
		t.Fatalf("out-of-range accepted %+v %v", tel, err)
	}
	p.status.Store(`[]`)
	if _, err := newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); !errors.Is(err, lan.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestRedirectDoesNotLeakKey(t *testing.T) {
	var leaked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Add(1)
		}
		fmt.Fprint(w, printing("PRINTING"))
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	_, err := newAdapter(t, srv.URL, true).Telemetry(context.Background())
	if err == nil || leaked.Load() != 0 || strings.Contains(err.Error(), apiKey) {
		t.Fatal("redirect followed", err, leaked.Load())
	}
}

func TestActionsFailClosedAndNoLeak(t *testing.T) {
	p := newPrinter(t, printing("PRINTING"))
	a := newAdapter(t, p.srv.URL, true)
	before := p.calls.Load()
	for _, act := range []string{bridgev1.ActionBlink, "gcode", "stop"} {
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
	all := string(raw) + logs.String() + fmt.Sprintf("%v %+v %s %s", a, a, a.Vendor(), a.Model())
	for _, secret := range []string{apiKey, "127.0.0.1", "private"} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q in %s", secret, all)
		}
	}
}

// [C3] the job name is published only when /api/v1/job matches the job id from /api/v1/status.
func TestJobNameRequiresMatchingID(t *testing.T) {
	p := newPrinter(t, strings.Replace(printing("PRINTING"), `"id":7`, `"id":8`, 1))
	tel, err := newAdapter(t, p.srv.URL, true).Telemetry(context.Background())
	if err != nil || tel.TaskName != "" || p.jobCalls.Load() != 1 {
		t.Fatalf("name of another job published: %q %v", tel.TaskName, err)
	}
	p.status.Store(printing("PAUSED"))
	if tel, _ = newAdapter(t, p.srv.URL, false).Telemetry(context.Background()); tel.RemainingMin != nil {
		t.Fatal("ETA only while printing")
	}
}
