package octoprint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModelProviderDownloadsLocalGCode(t *testing.T) {
	gcode := ";LAYER_CHANGE\n;Z:0.2\nG1 X0 Y0 Z0.2\nG1 X10 Y0 E1\nG1 X10 Y10 E2\nG1 X0 Y10 E3\nG1 X0 Y0 E4\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/job":
			_, _ = w.Write([]byte(`{"state":"Printing","job":{"file":{"name":"cube.gcode","origin":"local","path":"folder/cube.gcode"}},"progress":{"completion":50}}`))
		case "/api/printer":
			_, _ = w.Write([]byte(`{"temperature":{"tool0":{"actual":210,"target":210},"bed":{"actual":60,"target":60}}}`))
		case "/downloads/files/local/folder/cube.gcode":
			_, _ = w.Write([]byte(gcode))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a, err := New(Config{LocalRef: "ender", Vendor: "octoprint", Model: "Ender3", BaseURL: srv.URL, APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Telemetry(context.Background()); err != nil {
		t.Fatal(err)
	}
	key, err := a.ActiveJobKey(context.Background())
	if err != nil || key != "local\x00folder/cube.gcode" {
		t.Fatalf("ActiveJobKey = (%q, %v)", key, err)
	}
	pm, err := a.FetchPrintModel(context.Background(), key)
	if err != nil || len(pm.OP3DBytes) == 0 {
		t.Fatalf("FetchPrintModel = (%v, %v)", pm, err)
	}
}
