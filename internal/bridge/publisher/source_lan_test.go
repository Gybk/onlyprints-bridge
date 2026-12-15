package publisher

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

// [B2] local video sources obey the LAN policy: no public/metadata peers, no redirects.
func TestPushSourceIsLANOnly(t *testing.T) {
	dst := Target{URL: "rtmps://127.0.0.1:1/p/0123456789abcdef0123456789abcdef?token=x", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "ingest.test"}}
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/stream.mp4", http.StatusFound)
	}))
	defer redirect.Close()
	for name, src := range map[string]adapter.VideoSource{
		"public rtsp":   {URL: "rtsp://8.8.8.8:554/live", Container: adapter.ContainerRTSP},
		"metadata rtsp": {URL: "rtsp://169.254.169.254:554/live", Container: adapter.ContainerRTSP},
		"public fmp4":   {URL: "http://8.8.8.8/api/stream.mp4", Container: adapter.ContainerFMP4},
		"metadata fmp4": {URL: "http://[::ffff:169.254.169.254]/latest/meta-data", Container: adapter.ContainerFMP4},
		"redirect fmp4": {URL: redirect.URL + "/api/stream.mp4", Container: adapter.ContainerFMP4},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		start := time.Now()
		err := (&RTMPPusher{}).Push(ctx, src, dst)
		cancel()
		if err == nil || time.Since(start) > 2*time.Second {
			t.Errorf("%s: source not refused promptly: %v (%v)", name, err, time.Since(start))
		}
	}
	if hits.Load() != 0 {
		t.Fatal("fMP4 source redirect was followed")
	}
}

// rtspRedirector answers OPTIONS with 200 and DESCRIBE with 302 to location.
func rtspRedirector(t *testing.T, location string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					method, cseq := strings.Fields(line)[0], ""
					for {
						h, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if h == "\r\n" {
							break
						}
						if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(k, "CSeq") {
							cseq = strings.TrimSpace(v)
						}
					}
					resp := "RTSP/1.0 200 OK\r\nCSeq: " + cseq + "\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n"
					if method == "DESCRIBE" {
						resp = "RTSP/1.0 302 Moved Temporarily\r\nCSeq: " + cseq + "\r\nLocation: " + location + "\r\n\r\n"
					}
					if _, err := c.Write([]byte(resp)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// [B2] an RTSP 302 to another LAN address must not open a second connection.
func TestRTSPRedirectRefused(t *testing.T) {
	var accepted atomic.Int32
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go func() {
		for {
			c, err := other.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	addr := rtspRedirector(t, "rtsp://"+other.Addr().String()+"/stolen")
	dst := Target{URL: "rtmps://127.0.0.1:1/p/0123456789abcdef0123456789abcdef?token=x", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "ingest.test"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	src := adapter.VideoSource{URL: "rtsp://user:pw@" + addr + "/live", Container: adapter.ContainerRTSP}
	if err := (&RTMPPusher{}).Push(ctx, src, dst); err == nil {
		t.Fatal("redirected RTSP source accepted")
	}
	time.Sleep(100 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatal("RTSP redirect opened a second connection")
	}
}
