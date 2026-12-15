// Package setupui serves the loopback-only Bridge setup wizard.
package setupui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/discovery"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

//go:embed index.html
var page string

//go:embed setup.js
var script string

//go:embed setup.css
var style string

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

type Options struct {
	StateDir, AdaptersPath, ControlURL, Version string
	Roots                                       []ed25519.PublicKey
	Build                                       func([]PrinterSpec, string) ([]adapter.PrinterAdapter, error)
}

type Server struct {
	opts                   Options
	listener               net.Listener
	token, csrf, localhost string
	mu                     sync.Mutex
	id                     *identity.Identity
	pair                   pairingState
	pending                pinChange
	done                   chan struct{}
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func Listen(addr string, o Options) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:49111"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return nil, errors.New("setup requires 127.0.0.1")
	}
	if o.AdaptersPath == "" {
		o.AdaptersPath = filepath.Join(o.StateDir, "adapters.json")
	}
	if o.ControlURL == "" {
		o.ControlURL = "https://onlyprints.cc"
	}
	u, err := url.Parse(o.ControlURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("invalid control URL")
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	id, err := LoadIdentity(o.StateDir)
	if err != nil {
		ln.Close()
		return nil, err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return &Server{opts: o, listener: ln, localhost: "localhost:" + port, id: id, token: token(), csrf: token(), done: make(chan struct{})}, nil
}

func (s *Server) URL() string { return "http://" + s.listener.Addr().String() + "/#t=" + s.token }

func (s *Server) Serve(ctx context.Context) error {
	h := &http.Server{Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 180 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx }}
	result := make(chan error, 1)
	go func() { result <- h.Serve(s.listener) }()
	select {
	case <-s.done:
	case <-ctx.Done():
	case err := <-result:
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return h.Shutdown(shutdown)
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Host != s.listener.Addr().String() && r.Host != s.localhost {
		w.WriteHeader(403)
		return
	}
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	if (origin != "" && origin != "http://"+r.Host) || (site != "" && site != "same-origin" && site != "none") {
		w.WriteHeader(403)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !equal(r.Header.Get("X-OP-Setup-Token"), s.token) {
			w.WriteHeader(401)
			return
		}
		// Browsers omit Origin on same-origin GET. Require fetch metadata in its place.
		if (origin == "" && !(r.Method == "GET" && site == "same-origin")) || (site != "" && site != "same-origin") || !equal(r.Header.Get("X-OP-CSRF"), s.csrf) {
			w.WriteHeader(403)
			return
		}
		if (r.URL.Path == "/api/state" && r.Method != "GET") || (r.URL.Path != "/api/state" && r.Method != "POST") {
			w.WriteHeader(405)
			return
		}
		if !s.mu.TryLock() {
			w.WriteHeader(409)
			return
		}
		defer s.mu.Unlock()
		h.Set("Content-Type", "application/json")
		result, err := s.api(w, r)
		if err != nil {
			w.WriteHeader(400)
			body := map[string]string{"error": err.Error()}
			var ce codedError
			if errors.As(err, &ce) {
				body["code"] = ce.code
			}
			result = body
		}
		json.NewEncoder(w).Encode(result)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	switch r.URL.Path {
	case "/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, strings.Replace(page, "{{csrf}}", s.csrf, 1))
	case "/setup.js":
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, script)
	case "/setup.css":
		h.Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, style)
	default:
		w.WriteHeader(404)
	}
}

// discoveredNeedsAuth hints which discovered kinds need a key before the first
// connect; Moonraker is tried without one and asks for it only on 401/403.
var discoveredNeedsAuth = map[string]bool{"bambu_direct": true, "prusalink": true, "octoprint": true}

// discoveredSchemes: mDNS adverts carry no TLS hint, so REST printers start on http
// (an https printer is reached through /api/probe or the manual URL).
var discoveredSchemes = map[string]string{"moonraker": "http", "prusalink": "http", "octoprint": "http", "rtspgeneric": "rtsp"}

// codedError adds a machine-readable code to a user-facing error.
type codedError struct{ code, msg string }

func (e codedError) Error() string { return e.msg }

func (s *Server) paired() bool { return s.id.DeviceID != uuid.Nil && s.id.ChannelID != uuid.Nil }

func (s *Server) api(w http.ResponseWriter, r *http.Request) (any, error) {
	ctx := r.Context()
	var in printerInput
	if r.Method == "POST" {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if err != nil || len(b) > 0 && bridgev1.DecodeStrict(b, &in) != nil {
			return nil, errors.New("Проверьте поля формы.")
		}
	}
	switch r.URL.Path {
	case "/api/state":
		return s.state()
	case "/api/discover":
		type localResult struct {
			discovery.DiscoveredPrinter
			Serial    string `json:"serial,omitempty"`
			NeedsAuth bool   `json:"needs_auth"`
			Scheme    string `json:"scheme,omitempty"`
		}
		results := []localResult{}
		for _, p := range discovery.Scan(ctx) {
			results = append(results, localResult{p, p.Serial, discoveredNeedsAuth[p.Kind], discoveredSchemes[p.Kind]})
		}
		return results, nil
	case "/api/probe":
		return s.probeHost(ctx, in.Host)
	case "/api/printers", "/api/test-printer":
		return s.printer(ctx, in, r.URL.Path == "/api/printers")
	case "/api/confirm-spki":
		change := s.pending
		if change.device == nil || time.Now().After(change.expires) || change.ref != in.LocalRef || change.device.ConfirmSPKI(in.Pin) != nil {
			return nil, errors.New("Ключ не совпадает. Повторите проверку связи.")
		}
		s.pending = pinChange{}
		return map[string]bool{"confirmed": true}, nil
	case "/api/pairing/start":
		return s.start(ctx)
	case "/api/pairing/poll":
		return s.poll(ctx)
	case "/api/pairing/confirm":
		return s.confirm(ctx)
	case "/api/finish":
		if _, err := LoadLocalConfig(s.opts.AdaptersPath); err != nil || !s.paired() || len(s.opts.Roots) == 0 {
			return nil, errors.New("Сначала сохраните принтер и привяжите Bridge.")
		}
		select {
		case <-s.done:
		default:
			close(s.done)
		}
		return map[string]bool{"ready": true}, nil
	}
	return nil, errors.New("Неизвестный запрос.")
}
