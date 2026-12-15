package prusalink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

func TestModelProviderFetchesGCodeAndSkipsBGCode(t *testing.T) {
	gcode := ";LAYER_CHANGE\n;Z:0.2\nG1 X0 Y0 Z0.2\nG1 X12 Y0 E1\nG1 X12 Y12 E2\nG1 X0 Y12 E3\nG1 X0 Y0 E4\n"
	dlPath := "/usb/benchy.gcode"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{"printer":{"state":"PRINTING"},"job":{"id":7,"progress":25}}`))
		case "/api/v1/job":
			_, _ = w.Write([]byte(`{"id":7,"file":{"name":"benchy","refs":{"download":"` + dlPath + `"}}}`))
		case "/usb/benchy.gcode":
			_, _ = w.Write([]byte(gcode))
		case "/usb/benchy.bgcode":
			_, _ = w.Write([]byte("GCDE\x00\x00"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a, err := New(Config{LocalRef: "mk4", Vendor: "prusa", Model: "MK4", BaseURL: srv.URL, APIKey: "prusa-secret-key", ShowTaskName: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Telemetry(context.Background()); err != nil {
		t.Fatal(err)
	}
	key, err := a.ActiveJobKey(context.Background())
	if err != nil || key == "" {
		t.Fatalf("ActiveJobKey = (%q, %v)", key, err)
	}
	pm, err := a.FetchPrintModel(context.Background(), key)
	if err != nil || len(pm.OP3DBytes) == 0 {
		t.Fatalf("FetchPrintModel = (%v, %v)", pm, err)
	}

	dlPath = "/usb/benchy.bgcode"
	a2, _ := New(Config{LocalRef: "mk4", Vendor: "prusa", Model: "MK4", BaseURL: srv.URL, APIKey: "prusa-secret-key"})
	_, _ = a2.Telemetry(context.Background())
	key2, _ := a2.ActiveJobKey(context.Background())
	if _, err := a2.FetchPrintModel(context.Background(), key2); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for .bgcode, got %v", err)
	}
}
