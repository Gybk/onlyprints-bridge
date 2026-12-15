package go2rtc

import (
	"context"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

func TestShadowAdapter(t *testing.T) {
	a, err := New(Config{LocalRef: "h2s", Vendor: "bambu", Model: "H2S", Source: "h2s"})
	if err != nil {
		t.Fatal(err)
	}
	src, err := a.VideoSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if src.URL != "http://print-stream-go2rtc:1984/api/stream.mp4?src=h2s" || src.Container != adapter.ContainerFMP4 || src.Codec != "h264" || src.TLSConfig != nil {
		t.Fatalf("unexpected source %+v", src)
	}
	for _, cfg := range []Config{
		{LocalRef: "h2s", Vendor: "bambu", Source: "h2s&src=other"},
		{LocalRef: "h2s", Vendor: "bambu", Source: "h2s", BaseURL: "rtsps://print-stream-go2rtc:8554"},
		{LocalRef: "h2s", Vendor: "bambu", Source: "h2s", BaseURL: "http://admin:pw@print-stream-go2rtc:1984"},
		{LocalRef: "h2s", Vendor: "bambu", Source: "h2s", BaseURL: "http://print-stream-go2rtc:1984/api/config"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	if res, _ := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: "blink_chamber_light"}); res.Status != "rejected" {
		t.Fatal("shadow adapter executed a hardware action")
	}
}
