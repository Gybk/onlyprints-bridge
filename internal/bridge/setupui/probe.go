package setupui

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const (
	probeTimeout    = 2500 * time.Millisecond
	probeTLSTimeout = 1500 * time.Millisecond
	probeMaxBody    = 64 << 10
)

var (
	errProbeHost   = errors.New("Введите IP или имя принтера в локальной сети, например 192.168.1.50 или voron.local.")
	probeSerial    = regexp.MustCompile(`^[A-Za-z0-9]{8,32}$`)
	defaultProber  = prober{bambuPort: "8883", rtspPorts: []string{"554", "8554"}, octoPorts: []string{"80", "5000"}}
	kindPreference = []string{"bambu_direct", "moonraker", "prusalink", "octoprint", "rtspgeneric"}
)

// probeResult mirrors the discovery card so the wizard can select it directly.
// Serial stays on this loopback page only (it never leaves the Bridge).
type probeResult struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	Hint      string `json:"hint"`
	NeedsAuth bool   `json:"needs_auth"`
	Serial    string `json:"serial,omitempty"`
	// Scheme keeps https printers on https in the wizard (never downgraded).
	Scheme string `json:"scheme,omitempty"`
}

type prober struct {
	bambuPort string
	rtspPorts []string
	octoPorts []string
	// client builds the LAN-only HTTP client (tests add their TLS roots).
	client func() *http.Client
}

func (p prober) httpClient() *http.Client {
	if p.client != nil {
		return p.client()
	}
	return lan.HTTPClient()
}

type probeTarget struct{ scheme, host, port string }

// parseProbeTarget accepts an IP, a name, host:port or a URL; only the host and
// port are kept (credentials, paths and queries are dropped and never used).
func parseProbeTarget(raw string) (probeTarget, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return probeTarget{}, errProbeHost
	}
	t := probeTarget{scheme: "http"}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return probeTarget{}, errProbeHost
		}
		t.scheme = strings.ToLower(u.Scheme)
		switch t.scheme {
		case "http", "https", "rtsp", "rtsps":
		default:
			return probeTarget{}, errProbeHost
		}
		t.host, t.port = u.Hostname(), u.Port()
	} else if h, p, err := net.SplitHostPort(raw); err == nil {
		t.host, t.port = h, p
	} else {
		t.host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	t.host = strings.ToLower(strings.TrimSuffix(t.host, "."))
	if !lan.ValidHost(t.host) {
		return probeTarget{}, errProbeHost
	}
	if t.port != "" {
		if n, err := strconv.Atoi(t.port); err != nil || n < 1 || n > 65535 {
			return probeTarget{}, errProbeHost
		}
	}
	return t, nil
}

func port16(p string) uint16 {
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

// probeHost identifies the printer behind a LAN address entered by the owner.
// Every connection goes through the LAN-only dialer (also after DNS) with no
// redirects or proxies; responses carry no raw errors or credentials.
func (s *Server) probeHost(ctx context.Context, raw string) (any, error) {
	t, err := parseProbeTarget(raw)
	if err != nil {
		return nil, err
	}
	return defaultProber.run(ctx, t), nil
}

func (p prober) run(ctx context.Context, t probeTarget) []probeResult {
	out := []probeResult{}
	if t.scheme == "rtsp" || t.scheme == "rtsps" {
		port := t.port
		if port == "" {
			port = map[string]string{"rtsp": "554", "rtsps": "322"}[t.scheme]
		}
		return append(out, probeResult{Kind: "rtspgeneric", Host: t.host, Port: port16(port), Hint: "IP-камера RTSP", Scheme: t.scheme})
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	client := p.httpClient()
	client.Timeout = probeTimeout
	defer client.CloseIdleConnections()

	var (
		mu    sync.Mutex
		found = map[string]probeResult{}
		wg    sync.WaitGroup
	)
	add := func(r probeResult) {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := found[r.Kind]; !ok {
			r.Host = t.host
			if r.Kind != "bambu_direct" {
				r.Scheme = t.scheme // the REST API answered on this scheme
			}
			r.Name = lan.Redact(r.Name, r.Serial)
			r.Model = lan.Redact(r.Model, r.Serial)
			found[r.Kind] = r
		}
	}
	base := func(port string) string { return t.scheme + "://" + net.JoinHostPort(t.host, port) }

	moonPort := t.port
	switch {
	case moonPort == "" && t.scheme == "https":
		moonPort = "443"
	case moonPort == "":
		moonPort = "7125"
	}
	wg.Go(func() {
		if r, ok := probeMoonraker(ctx, client, base(moonPort)); ok {
			r.Port = port16(moonPort)
			add(r)
		}
	})
	apiPorts := p.octoPorts
	switch {
	case t.port != "":
		apiPorts = []string{t.port}
	case t.scheme == "https":
		apiPorts = []string{"443"} // a TLS front end is not on the plain-http defaults
	}
	for _, port := range apiPorts {
		wg.Go(func() {
			for _, r := range probeVersionAPI(ctx, client, base(port)) {
				r.Port = port16(port)
				add(r)
			}
		})
	}
	wg.Go(func() {
		if r, ok := probeBambu(ctx, net.JoinHostPort(t.host, p.bambuPort)); ok {
			r.Port = port16(p.bambuPort)
			add(r)
		}
	})
	rtsp := make(chan string, len(p.rtspPorts))
	for _, port := range p.rtspPorts {
		wg.Go(func() {
			d := lan.Dialer()
			d.Timeout = probeTLSTimeout
			if c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.host, port)); err == nil {
				c.Close()
				rtsp <- port
			}
		})
	}
	wg.Wait()
	close(rtsp)
	for _, kind := range kindPreference[:len(kindPreference)-1] {
		if r, ok := found[kind]; ok {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		// A bare camera only when no printer API answered.
		best := ""
		for port := range rtsp {
			if best == "" || port16(port) < port16(best) {
				best = port
			}
		}
		if best != "" {
			out = append(out, probeResult{Kind: "rtspgeneric", Host: t.host, Port: port16(best), Hint: "IP-камера RTSP", Scheme: "rtsp"})
		}
	}
	return out
}

type probeResponse struct {
	status int
	header http.Header
	body   []byte
}

func probeGet(ctx context.Context, c *http.Client, rawURL string) (probeResponse, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return probeResponse{}, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return probeResponse{}, false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, probeMaxBody))
	if err != nil {
		return probeResponse{}, false
	}
	return probeResponse{resp.StatusCode, resp.Header, b}, true
}

func probeMoonraker(ctx context.Context, c *http.Client, base string) (probeResult, bool) {
	r, ok := probeGet(ctx, c, base+"/server/info")
	if !ok {
		return probeResult{}, false
	}
	switch r.status {
	case http.StatusOK:
		var info struct {
			Result struct {
				KlippyState      *string `json:"klippy_state"`
				MoonrakerVersion *string `json:"moonraker_version"`
			} `json:"result"`
		}
		if json.Unmarshal(r.body, &info) == nil && (info.Result.KlippyState != nil || info.Result.MoonrakerVersion != nil) {
			return probeResult{Kind: "moonraker", Hint: "Klipper"}, true
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		// Moonraker errors are {"error":{"code":401,"message":...}}.
		var e struct {
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if (json.Unmarshal(r.body, &e) == nil && e.Error != nil && e.Error.Code == r.status) ||
			strings.Contains(strings.ToLower(string(r.body)+r.header.Get("Server")), "moonraker") {
			return probeResult{Kind: "moonraker", Hint: "Klipper", NeedsAuth: true}, true
		}
	}
	return probeResult{}, false
}

// probeVersionAPI tells PrusaLink from OctoPrint by their /api/version answers.
func probeVersionAPI(ctx context.Context, c *http.Client, base string) []probeResult {
	r, ok := probeGet(ctx, c, base+"/api/version")
	if !ok {
		return nil
	}
	headers := strings.ToLower(r.header.Get("Server") + " " + r.header.Get("WWW-Authenticate"))
	text := strings.ToLower(string(r.body))
	switch r.status {
	case http.StatusOK:
		var v struct {
			API      *string `json:"api"`
			Server   *string `json:"server"`
			Text     string  `json:"text"`
			Original string  `json:"original"`
			Hostname *string `json:"hostname"`
			Printer  any     `json:"printer"`
		}
		if json.Unmarshal(r.body, &v) != nil {
			return nil
		}
		low := strings.ToLower(v.Text + " " + v.Original)
		switch {
		case strings.Contains(low, "prusalink") || strings.Contains(headers, "prusa") || v.Hostname != nil || v.Printer != nil:
			return []probeResult{{Kind: "prusalink", Hint: "PrusaLink", Model: v.Original}}
		case strings.Contains(low, "octoprint") || (v.API != nil && v.Server != nil):
			return []probeResult{{Kind: "octoprint", Hint: "OctoPrint"}}
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		switch {
		case strings.Contains(headers, "prusa") || strings.Contains(headers, "printer api") || strings.Contains(text, "prusalink"):
			return []probeResult{{Kind: "prusalink", Hint: "PrusaLink", NeedsAuth: true}}
		case strings.Contains(headers, "octoprint") || strings.Contains(text, "octoprint") || r.header.Get("X-Api-Key") != "" || strings.Contains(headers, "tornado"):
			return []probeResult{{Kind: "octoprint", Hint: "OctoPrint", NeedsAuth: true}}
		}
	}
	return nil
}

// probeBambu checks for the Bambu Lab MQTT TLS port. Verification is skipped
// only to read the self-signed leaf certificate: nothing is sent and the
// connection is closed right after the handshake.
func probeBambu(ctx context.Context, addr string) (probeResult, bool) {
	d := lan.Dialer()
	d.Timeout = probeTLSTimeout
	ctx, cancel := context.WithTimeout(ctx, probeTLSTimeout)
	defer cancel()
	td := tls.Dialer{NetDialer: d, Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // discovery probe only, no data trusted or sent
	c, err := td.DialContext(ctx, "tcp", addr)
	if err != nil {
		return probeResult{}, false
	}
	defer c.Close()
	r := probeResult{Kind: "bambu_direct", Hint: "Bambu Lab", NeedsAuth: true}
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) > 0 {
		leaf := certs[0]
		issuer := strings.ToLower(strings.Join(append(append([]string{leaf.Issuer.CommonName}, leaf.Issuer.Organization...), leaf.Subject.Organization...), " "))
		if probeSerial.MatchString(leaf.Subject.CommonName) && (strings.Contains(issuer, "bbl") || strings.Contains(issuer, "bambu")) {
			r.Serial = leaf.Subject.CommonName
		}
	}
	return r, true
}
