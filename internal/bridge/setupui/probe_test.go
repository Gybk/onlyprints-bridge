package setupui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

// closedPort returns a loopback port with nothing listening.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	return port
}

func quietProber(t *testing.T) prober {
	p := closedPort(t)
	return prober{bambuPort: p, rtspPorts: []string{p}, octoPorts: []string{p}}
}

func runProbe(t *testing.T, p prober, raw string) []probeResult {
	t.Helper()
	target, err := parseProbeTarget(raw)
	check(t, err)
	return p.run(t.Context(), target)
}

func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestProbeTargetParsing(t *testing.T) {
	for raw, want := range map[string]probeTarget{
		"192.168.1.50":                {"http", "192.168.1.50", ""},
		"Voron.local":                 {"http", "voron.local", ""},
		"192.168.1.50:7125":           {"http", "192.168.1.50", "7125"},
		"http://voron.local:7125/x?y": {"http", "voron.local", "7125"},
		"[fd00::5]:80":                {"http", "fd00::5", "80"},
		"rtsps://cam.local:322/live":  {"rtsps", "cam.local", "322"},
	} {
		got, err := parseProbeTarget(raw)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "8.8.8.8", "8.8.8.8:7125", "http://8.8.8.8", "169.254.169.254", "http://169.254.169.254/latest/meta-data",
		"fd00:00c1::a9fe:a9fe", "[fd00:ec2::254]:80", "100.100.100.200", "0.0.0.0", "ftp://printer.local", "file:///etc/passwd",
		"printer.local:0", "printer.local:70000", "bad host!", "[::ffff:8.8.8.8]:80"} {
		if _, err := parseProbeTarget(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestProbeEndpointRejectsNonLAN(t *testing.T) {
	s := openTest(t, Options{})
	for _, host := range []string{"8.8.8.8", "169.254.169.254", "fd00:00c1::a9fe:a9fe", "http://100.100.100.200/latest", "metadata.google.internal:80/x y"} {
		body, _ := json.Marshal(map[string]string{"host": host})
		if out := s.call(t, "/api/probe", string(body), 400); strings.Contains(out, "169.254") || strings.Contains(out, "8.8.8.8") {
			t.Errorf("%s: error echoes the address: %s", host, out)
		}
	}
}

func TestProbeMoonraker(t *testing.T) {
	open := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server/info" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"result":{"klippy_state":"ready","moonraker_version":"v0.9"}}`))
	})
	s := openTest(t, Options{})
	var got []probeResult
	check(t, json.Unmarshal([]byte(s.call(t, "/api/probe", `{"host":"http://`+open+`"}`, 200)), &got))
	host, port, _ := net.SplitHostPort(open)
	if len(got) != 1 || got[0].Kind != "moonraker" || got[0].NeedsAuth || got[0].Host != host || got[0].Port != port16(port) {
		t.Fatalf("open moonraker: %+v", got)
	}
	locked := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":{"code":401,"message":"Unauthorized","traceback":""}}`))
	})
	got = runProbe(t, quietProber(t), locked)
	if len(got) != 1 || got[0].Kind != "moonraker" || !got[0].NeedsAuth {
		t.Fatalf("locked moonraker: %+v", got)
	}
}

func TestProbePrusaLinkAndOctoPrint(t *testing.T) {
	for name, tc := range map[string]struct {
		h         http.HandlerFunc
		kind      string
		needsAuth bool
	}{
		"prusalink": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"api":"2.0.0","server":"2.1.2","original":"PrusaLink MK4","text":"PrusaLink","hostname":"prusa-mk4"}`))
		}, "prusalink", false},
		"prusalink digest": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Digest realm="Printer API", nonce="abc"`)
			w.WriteHeader(401)
		}, "prusalink", true},
		"octoprint": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"api":"0.1","server":"1.10.2","text":"OctoPrint 1.10.2"}`))
		}, "octoprint", false},
		"octoprint locked": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"You don't have the permission to access OctoPrint"}`))
		}, "octoprint", true},
	} {
		addr := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/version" {
				http.NotFound(w, r)
				return
			}
			tc.h(w, r)
		})
		got := runProbe(t, quietProber(t), addr)
		if len(got) != 1 || got[0].Kind != tc.kind || got[0].NeedsAuth != tc.needsAuth {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestProbeIgnoresRedirects(t *testing.T) {
	var followed atomic.Bool
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
		w.Write([]byte(`{"result":{"klippy_state":"ready"}}`))
	})
	addr := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+target+r.URL.Path, http.StatusFound)
	})
	if got := runProbe(t, quietProber(t), addr); len(got) != 0 || followed.Load() {
		t.Fatalf("redirect followed: %+v", got)
	}
}

func tlsListener(t *testing.T, subject, issuer string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject}, Issuer: pkix.Name{CommonName: issuer},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: issuer}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
	check(t, err)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	check(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = c.Read(make([]byte, 1))
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func TestProbeBambuTLS(t *testing.T) {
	const serial = "01P00A000000001"
	for name, tc := range map[string]struct {
		subject, issuer, serial string
	}{
		"bambu cert":   {serial, "BBL CA", serial},
		"foreign cert": {serial, "Mosquitto Test CA", ""},
		"no serial cn": {"printer local!", "BBL CA", ""},
	} {
		p := quietProber(t)
		p.bambuPort = tlsListener(t, tc.subject, tc.issuer)
		got := runProbe(t, p, "127.0.0.1")
		if len(got) != 1 || got[0].Kind != "bambu_direct" || !got[0].NeedsAuth || got[0].Serial != tc.serial || got[0].Port != port16(p.bambuPort) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestProbeRTSP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p := quietProber(t)
	p.rtspPorts = []string{port}
	if got := runProbe(t, p, "127.0.0.1"); len(got) != 1 || got[0].Kind != "rtspgeneric" || got[0].Port != port16(port) {
		t.Fatalf("rtsp camera: %+v", got)
	}
	// A printer API wins over an open camera port.
	moon := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"result":{"klippy_state":"ready"}}`)) })
	if got := runProbe(t, p, moon); len(got) != 1 || got[0].Kind != "moonraker" {
		t.Fatalf("printer must win: %+v", got)
	}
	s := openTest(t, Options{})
	url := "rtsp://" + "viewer" + ":" + "fixture-cam-pass" + "@camera.local:8554/live"
	body, _ := json.Marshal(map[string]string{"host": url})
	out := s.call(t, "/api/probe", string(body), 200)
	if !strings.Contains(out, `"kind":"rtspgeneric"`) || !strings.Contains(out, `"port":8554`) || strings.Contains(out, "fixture-cam-pass") || strings.Contains(out, "viewer") {
		t.Fatalf("explicit rtsp: %s", out)
	}
}

// [B3] A printer answering on https stays on https; the scheme reaches the wizard.
func TestProbeKeepsHTTPS(t *testing.T) {
	for name, tc := range map[string]struct {
		path, body, kind string
	}{
		"moonraker": {"/server/info", `{"result":{"klippy_state":"ready"}}`, "moonraker"},
		"octoprint": {"/api/version", `{"api":"0.1","server":"1.10.2","text":"OctoPrint 1.10.2"}`, "octoprint"},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != tc.path {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(tc.body))
		}))
		p := quietProber(t)
		p.client = func() *http.Client {
			c := lan.HTTPClient()
			c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			return c
		}
		got := runProbe(t, p, srv.URL)
		if len(got) != 1 || got[0].Kind != tc.kind || got[0].Scheme != "https" {
			t.Errorf("%s over https: %+v", name, got)
		}
		plain := runProbe(t, quietProber(t), "http://"+serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(tc.body)) }))
		if len(plain) != 1 || plain[0].Scheme != "http" {
			t.Errorf("%s over http: %+v", name, plain)
		}
		srv.Close()
	}
	target, err := parseProbeTarget("https://voron.local")
	check(t, err)
	if target.scheme != "https" || target.port != "" {
		t.Fatalf("https target: %+v", target)
	}
}
