package mjpeg

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

func TestParseStreamURLAndAdapter(t *testing.T) {
	a, err := New(Config{
		LocalRef:  "cam-1",
		Vendor:    "creality",
		Model:     "K1",
		StreamURL: "http://user:secretpass@192.168.1.50:8080/?action=stream",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(a.String(), "secretpass") || strings.Contains(a.String(), "192.168.1.50") {
		t.Fatalf("Adapter.String leaked URL/credentials: %q", a.String())
	}
	src, err := a.VideoSource(context.Background())
	if err != nil || src.Container != adapter.ContainerMJPEG || src.Codec != "mjpeg" {
		t.Fatalf("unexpected VideoSource: %+v, err=%v", src, err)
	}

	for _, bad := range []string{
		"",
		"rtsp://192.168.1.50:554/live",
		"file:///etc/passwd",
		"http://8.8.8.8:8080/?action=stream",
		"http://169.254.169.254/latest/meta-data/",
		"http://192.168.1.50:99999/?action=stream",
	} {
		if _, err := ParseStreamURL(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestProbe(t *testing.T) {
	frame := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xff, 0xd9}
	mux := http.NewServeMux()
	mux.HandleFunc("/mjpeg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
		_, _ = w.Write([]byte("--frame\r\nContent-Type: image/jpeg\r\n\r\n"))
		_, _ = w.Write(frame)
		_, _ = w.Write([]byte("\r\n--frame--\r\n"))
	})
	mux.HandleFunc("/snap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(frame)
	})
	mux.HandleFunc("/html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>not mjpeg</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if err := Probe(context.Background(), srv.URL+"/mjpeg"); err != nil {
		t.Fatalf("multipart probe failed: %v", err)
	}
	if err := Probe(context.Background(), srv.URL+"/snap"); err != nil {
		t.Fatalf("jpeg probe failed: %v", err)
	}
	if err := Probe(context.Background(), srv.URL+"/html"); err == nil {
		t.Fatal("expected html probe to fail")
	}
	if err := Probe(context.Background(), srv.URL+"/missing"); err == nil {
		t.Fatal("expected 404 probe to fail")
	}
}
