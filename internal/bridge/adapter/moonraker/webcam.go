package moonraker

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/mjpeg"
)

const webcamDiscoverTimeout = 2500 * time.Millisecond

type webcamEntry struct {
	Enabled   *bool  `json:"enabled"`
	Service   string `json:"service"`
	StreamURL string `json:"stream_url"`
}

type webcamsResponse struct {
	Result struct {
		Webcams []webcamEntry `json:"webcams"`
	} `json:"result"`
}

// DiscoverWebcam queries Moonraker's /server/webcams/list and falls back to the
// standard Creality/Fluidd MJPEG port (:8080/?action=stream) on the printer host.
// It returns ("rtsp", url) or ("mjpeg", url) when a valid local stream is found.
func DiscoverWebcam(ctx context.Context, baseURL, apiKey string) (kind string, streamURL string) {
	base, err := lan.ParseBaseURL(baseURL)
	if err != nil {
		return "", ""
	}
	baseParsed, err := url.Parse(base)
	if err != nil {
		return "", ""
	}
	c := lan.HTTPClient()
	defer c.CloseIdleConnections()

	var resp webcamsResponse
	if _, err := lan.GetJSON(ctx, c, base+"/server/webcams/list", apiKey, &resp); err == nil {
		for _, w := range resp.Result.Webcams {
			if w.Enabled != nil && !*w.Enabled {
				continue
			}
			resolved := resolveWebcamURL(baseParsed, w.StreamURL)
			if resolved == "" {
				continue
			}
			u, perr := url.Parse(resolved)
			if perr != nil || !lan.ValidHost(u.Hostname()) {
				continue
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme == "rtsp" || scheme == "rtsps" {
				return "rtsp", resolved
			}
			if (scheme == "http" || scheme == "https") && !strings.Contains(strings.ToLower(w.Service), "webrtc") {
				pctx, cancel := context.WithTimeout(ctx, webcamDiscoverTimeout)
				err := mjpeg.Probe(pctx, resolved)
				cancel()
				if err == nil {
					return "mjpeg", resolved
				}
			}
		}
	}

	// Fallback for Creality K1/K1C/K2/Ender-3 V3 KE and ustreamer setups without Moonraker webcam entries.
	fallback := "http://" + net.JoinHostPort(baseParsed.Hostname(), "8080") + "/?action=stream"
	pctx, cancel := context.WithTimeout(ctx, webcamDiscoverTimeout)
	defer cancel()
	if mjpeg.Probe(pctx, fallback) == nil {
		return "mjpeg", fallback
	}
	return "", ""
}

func resolveWebcamURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, ":") {
		raw = base.Scheme + "://" + base.Hostname() + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if !u.IsAbs() {
		u = base.ResolveReference(u)
	}
	return u.String()
}
