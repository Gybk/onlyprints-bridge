package setupui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/moonraker"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openTest(t *testing.T, o Options) *Server {
	t.Helper()
	o.StateDir = filepath.Join(t.TempDir(), "state")
	s, err := Listen("127.0.0.1:0", o)
	check(t, err)
	t.Cleanup(func() { s.listener.Close() })
	return s
}

func (s *Server) request(path, body string) *http.Request {
	method := "POST"
	if body == "" {
		method = "GET"
	}
	base := "http://" + s.listener.Addr().String()
	r := httptest.NewRequest(method, base+path, strings.NewReader(body))
	r.Header.Set("X-OP-Setup-Token", s.token)
	r.Header.Set("X-OP-CSRF", s.csrf)
	r.Header.Set("Origin", base)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func (s *Server) call(t *testing.T, path, body string, want int) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, s.request(path, body))
	if w.Code != want {
		t.Fatalf("%s: got %d, want %d", path, w.Code, want)
	}
	return w.Body.String()
}

func TestLocalOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "localhost:0"} {
		if s, err := Listen(addr, Options{StateDir: t.TempDir()}); err == nil {
			s.listener.Close()
			t.Fatal(addr)
		}
	}
	s := openTest(t, Options{})
	for _, tc := range []struct {
		key, val string
		status   int
	}{
		{"Host", "evil.example:49111", 403}, {"Host", "localhost:123", 403}, {"Origin", "", 403}, {"Origin", "null", 403},
		{"Origin", "https://evil.example", 403}, {"Sec-Fetch-Site", "same-site", 403}, {"X-OP-CSRF", "", 403}, {"X-OP-CSRF", "bad", 403},
		{"X-OP-Setup-Token", "", 401}, {"X-OP-Setup-Token", "bad", 401},
	} {
		r := s.request("/api/printers", "{}")
		if tc.key == "Host" {
			r.Host = tc.val
		} else {
			r.Header.Set(tc.key, tc.val)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%s: %d", tc.key, w.Code)
		}
	}
	base, fragment, ok := strings.Cut(s.URL(), "#t=")
	legacy := s.request("/?t="+s.token, "")
	legacy.Header = make(http.Header)
	exchange := httptest.NewRecorder()
	s.ServeHTTP(exchange, legacy)
	if len(exchange.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("query token still sets a cookie")
	}
	if !ok || fragment != s.token || strings.Contains(base, "?") {
		t.Error("token must only be in fragment")
	}
	r := s.request("/", "")
	r.Header = make(http.Header)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe setup response")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'") || strings.Contains(csp, "unsafe-") {
		t.Fatal(csp)
	}
	html := w.Body.String()
	if w.Code != 200 || !strings.Contains(html, s.csrf) || strings.Contains(html, s.token) || !strings.Contains(html, `<script src="/setup.js" defer></script>`) || regexp.MustCompile(`(?i)<style| style=| on\w+=|<script>`).MatchString(html) {
		t.Fatal("invalid HTML")
	}
	js := s.call(t, "/setup.js", "", 200)
	if regexp.MustCompile(`innerHTML|outerHTML|setAttribute|insertAdjacentHTML|eval\(`).MatchString(js) {
		t.Fatal("DOM sink")
	}
	r = s.request("/api/state", "")
	r.Header.Del("X-OP-CSRF")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("GET needs CSRF")
	}
	r = s.request("/api/state", "")
	r.Header.Del("Origin")
	r.Header.Del("X-OP-Setup-Token")
	r.AddCookie(&http.Cookie{Name: "op_bridge_setup", Value: s.token})
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("cookie authenticated")
	}
	r.Header.Set("X-OP-Setup-Token", s.token)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("browser GET with fetch metadata")
	}
}

func TestSaveAndRedaction(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "sample-key" {
			t.Error("wrong api key")
		}
		w.Write([]byte(`{"result":{"status":{"print_stats":{"state":"printing"},"display_status":{"progress":0.42}}}}`))
	}))
	defer target.Close()
	s := openTest(t, Options{Build: func(specs []PrinterSpec, _ string) ([]adapter.PrinterAdapter, error) {
		sp := specs[0]
		a, err := moonraker.New(moonraker.Config{LocalRef: sp.LocalRef, BaseURL: sp.BaseURL, APIKey: sp.APIKey})
		return []adapter.PrinterAdapter{a}, err
	}})
	body := `{"type":"moonraker","local_ref":"desk","host":"` + target.URL + `","api_key":"sample-key"}`
	if !strings.Contains(s.call(t, "/api/test-printer", body, 200), "42%") {
		t.Fatal("missing progress")
	}
	s.call(t, "/api/printers", body, 200)
	s.call(t, "/api/printers", strings.Replace(body, "sample-key", "", 1), 200)
	s.call(t, "/api/printers", strings.ReplaceAll(strings.Replace(body, "sample-key", "", 1), target.URL, "http://localhost:9000"), 400)
	path := filepath.Join(s.id.StateDir, "adapters.json")
	st, err := os.Stat(path)
	check(t, err)
	lc, err := LoadLocalConfig(path)
	check(t, err)
	if (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) || lc.RemoteStart != "while_printing" || len(lc.Printers) != 1 || lc.Printers[0].APIKey != "sample-key" {
		t.Fatal("bad config")
	}
	lc.Printers = append(lc.Printers, PrinterSpec{LocalRef: "second", Type: "bambu_direct", AccessCode: "abc12345", Serial: "DEMOserial", RTSPURL: "rtsp://user:pass@localhost/secretpath", VideoRTSPURL: "rtsp://other:creds@localhost/"})
	b, err := json.Marshal(lc)
	check(t, err)
	check(t, os.WriteFile(path, b, 0600))
	state := s.call(t, "/api/state", "", 200)
	for _, key := range []string{`"access_code"`, `"api_key"`, "DEMOserial", "abc12345", "pass", "secretpath", "creds", "sample-key", "rtsp_url"} {
		if strings.Contains(state, key) {
			t.Fatal("leaked credential")
		}
	}
	for _, key := range []string{`"has_access_code":true`, `"has_api_key":true`} {
		if !strings.Contains(state, key) {
			t.Fatal(key)
		}
	}
}

func TestExplicitCameraPinChange(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	s := openTest(t, Options{Build: func(specs []PrinterSpec, dir string) ([]adapter.PrinterAdapter, error) {
		pins, err := rtspgeneric.NewFilePinStore(dir)
		if err != nil {
			return nil, err
		}
		p := specs[0]
		cam, err := rtspgeneric.New(rtspgeneric.Config{LocalRef: p.LocalRef, Vendor: p.Vendor, RTSPURL: p.RTSPURL, Pins: pins})
		return []adapter.PrinterAdapter{cam}, err
	}})
	pins, err := rtspgeneric.NewFilePinStore(s.id.StateDir)
	check(t, err)
	old := strings.Repeat("a", 64)
	check(t, pins.Put("cam", old))
	body := `{"type":"rtspgeneric","local_ref":"cam","rtsp_url":"rtsps://` + srv.Listener.Addr().String() + `/live"}`
	var got struct {
		Pin string `json:"pin"`
	}
	check(t, json.Unmarshal([]byte(s.call(t, "/api/test-printer", body, 200)), &got))
	want := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	if got.Pin != hex.EncodeToString(want[:]) {
		t.Fatal("unexpected pending SPKI")
	}
	ack := func(ref, pin string, status int) {
		t.Helper()
		s.call(t, "/api/confirm-spki", `{"local_ref":"`+ref+`","pin":"`+pin+`"}`, status)
	}
	ack("cam", old, 400)
	ack("other", got.Pin, 400)
	if stored, _, err := pins.Get("cam"); err != nil || stored != old {
		t.Fatal("changed without explicit confirmation")
	}
	ack("cam", got.Pin, 200)
	ack("cam", got.Pin, 400)
	if stored, _, err := pins.Get("cam"); err != nil || stored != got.Pin {
		t.Fatal("new key not persisted")
	}
}

func TestEditSecretsAndPolicy(t *testing.T) {
	for _, p := range []PrinterSpec{
		{Type: "bambu_direct", LocalRef: "p", Host: "printer.local", Serial: "DEMOserial", AccessCode: "abc12345", VideoRTSPURL: "rtsp://user:pass@camera.local/live"},
		{Type: "prusalink", LocalRef: "p", BaseURL: "http://printer.local", APIKey: "private", ActionsEnabled: false},
		{Type: "octoprint", LocalRef: "p", BaseURL: "http://printer.local", APIKey: "private", ShowTaskName: true},
		{Type: "rtspgeneric", LocalRef: "p", Vendor: "camera", RTSPURL: "rtsp://user:pass@camera.local/live"},
	} {
		before := p
		in := printerInput{Type: p.Type, LocalRef: p.LocalRef, Host: p.Host}
		check(t, in.update(&p))
		if before != p {
			t.Fatalf("%s changed implicitly", p.Type)
		}
	}
}

func TestStartRequiresTrustedControl(t *testing.T) {
	for _, u := range []string{"http://example.test", "https://name:password@example.test", "https://example.test/?t=token"} {
		if s, err := Listen("127.0.0.1:0", Options{ControlURL: u, StateDir: filepath.Join(t.TempDir(), "state")}); err == nil {
			s.listener.Close()
			t.Fatal("unsafe control URL")
		}
	}
	s := openTest(t, Options{})
	s.call(t, "/api/pairing/start", "{}", 400)
	s.call(t, "/api/pairing/confirm", "{}", 400)
}

func TestNoCredentialReuseAcrossPrinters(t *testing.T) {
	p := PrinterSpec{Type: "bambu_direct", LocalRef: "p", Host: "printer.local", Serial: "DEMOserial", AccessCode: "abc12345"}
	in := printerInput{Type: p.Type, LocalRef: p.LocalRef, Host: "another.local", AccessCode: "abc54321"}
	if in.update(&p) == nil {
		t.Fatal("old serial would be sent to a different host")
	}
}

func TestIdentityPermissions(t *testing.T) {
	s := openTest(t, Options{})
	if runtime.GOOS == "windows" {
		return
	}
	for name, mode := range map[string]os.FileMode{"": 0700, "device.key": 0600} {
		st, err := os.Stat(filepath.Join(s.id.StateDir, name))
		check(t, err)
		if st.Mode().Perm() != mode {
			t.Fatal("unexpected permissions", name)
		}
	}
}
