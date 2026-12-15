package moonraker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModelProviderDownloadsGCodeWithoutTaskNameLeak(t *testing.T) {
	gcode := ";FLAVOR:Marlin\n;filament_colour = #FF5500\n;LAYER_CHANGE\n;Z:0.2\nG1 X0 Y0 Z0.2 E0\nG1 X10 Y0 E1\nG1 X10 Y10 E2\nG1 X0 Y10 E3\nG1 X0 Y0 E4\n;LAYER_CHANGE\n;Z:0.4\nG1 X0 Y0 Z0.4 E4\nG1 X10 Y0 E5\nG1 X10 Y10 E6\nG1 X0 Y10 E7\nG1 X0 Y0 E8\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/printer/objects/query":
			_, _ = w.Write([]byte(`{"result":{"status":{"print_stats":{"state":"printing","filename":"dir/secret_part.gcode"},"display_status":{"progress":0.4}}}}`))
		case "/server/files/gcodes/dir/secret_part.gcode":
			_, _ = w.Write([]byte(gcode))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a, err := New(Config{LocalRef: "voron", Vendor: "voron", Model: "2.4", BaseURL: srv.URL, ShowTaskName: false})
	if err != nil {
		t.Fatal(err)
	}
	tel, err := a.Telemetry(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tel.TaskName != "" {
		t.Fatalf("TaskName leaked with ShowTaskName=false: %q", tel.TaskName)
	}
	key, err := a.ActiveJobKey(context.Background())
	if err != nil || key != "dir/secret_part.gcode" {
		t.Fatalf("ActiveJobKey = (%q, %v)", key, err)
	}
	pm, err := a.FetchPrintModel(context.Background(), key)
	if err != nil {
		t.Fatalf("FetchPrintModel: %v", err)
	}
	if len(pm.OP3DBytes) == 0 || pm.FilamentRGB != "#ff5500" || pm.SourceKind != "gcode" {
		t.Fatalf("unexpected PrintModel: len=%d color=%q kind=%q", len(pm.OP3DBytes), pm.FilamentRGB, pm.SourceKind)
	}
}
