package moonraker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDiscoverWebcam(t *testing.T) {
	frame := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xff, 0xd9}
	mux := http.NewServeMux()
	mux.HandleFunc("/webcam/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
		_, _ = w.Write([]byte("--frame\r\nContent-Type: image/jpeg\r\n\r\n"))
		_, _ = w.Write(frame)
		_, _ = w.Write([]byte("\r\n--frame--\r\n"))
	})
	mux.HandleFunc("/server/webcams/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"webcams": []map[string]any{
					{"enabled": false, "service": "mjpegstreamer", "stream_url": "/webcam/?action=stream"},
					{"enabled": true, "service": "mjpegstreamer", "stream_url": "http://8.8.8.8:8080/?action=stream"},
					{"enabled": true, "service": "webrtc-camerastreamer", "stream_url": "/webcam/webrtc"},
					{"enabled": true, "service": "mjpegstreamer-adaptive", "stream_url": "/webcam/?action=stream"},
				},
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	kind, got := DiscoverWebcam(context.Background(), srv.URL, "")
	if kind != "mjpeg" || got != srv.URL+"/webcam/?action=stream" {
		t.Fatalf("got (%q, %q), want (mjpeg, %s/webcam/?action=stream)", kind, got, srv.URL)
	}
}

func TestDiscoverWebcamRTSP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/server/webcams/list", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"webcams": []map[string]any{
					{"enabled": true, "service": "hlsstream", "stream_url": "rtsp://192.168.1.40:554/live"},
				},
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	kind, got := DiscoverWebcam(context.Background(), srv.URL, "")
	if kind != "rtsp" || got != "rtsp://192.168.1.40:554/live" {
		t.Fatalf("got (%q, %q)", kind, got)
	}
}

func TestDiscoverWebcamCrealityFallback(t *testing.T) {
	// Ensure resolveWebcamURL handles port-relative URLs cleanly.
	base, _ := url.Parse("http://192.168.1.50:7125")
	if got := resolveWebcamURL(base, ":8080/?action=stream"); got != "http://192.168.1.50:8080/?action=stream" {
		t.Fatalf("resolveWebcamURL(:8080) = %q", got)
	}
}
