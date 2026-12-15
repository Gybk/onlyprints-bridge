// Package lan holds the shared LAN-only guards of direct printer adapters:
// address validation, a dialer that refuses non-local IPs (also after DNS
// resolution), a redirect-free bounded HTTP client and telemetry bounds.
package lan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const (
	// Timeout bounds every dial, TLS handshake and HTTP exchange with a printer.
	Timeout = 5 * time.Second
	// MaxBody bounds a printer REST response.
	MaxBody = 256 << 10
)

var (
	// ErrNotLocal rejects a printer address outside loopback/private/link-local/CGNAT ranges.
	ErrNotLocal = errors.New("lan: address is not local")
	// ErrUnavailable is the only error REST adapters return for a failed poll (no URL, key or IP).
	ErrUnavailable = errors.New("printer unavailable")

	hostPattern = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	// metadata are cloud instance-metadata/DNS endpoints inside otherwise "local" ranges.
	metadata = []netip.Addr{
		netip.MustParseAddr("fd00:00c1::a9fe:a9fe"), // OCI IMDS IPv6
		netip.MustParseAddr("169.254.169.254"),      // AWS/GCP/Azure/OCI IMDS
		netip.MustParseAddr("169.254.169.253"),      // AWS VPC DNS
		netip.MustParseAddr("169.254.170.2"),        // AWS ECS task metadata
		netip.MustParseAddr("169.254.170.23"),       // AWS EKS pod identity
		netip.MustParseAddr("100.100.100.200"),      // Alibaba Cloud metadata
		netip.MustParseAddr("fd00:ec2::254"),        // AWS IMDS IPv6
		netip.MustParseAddr("fd00:ec2::253"),        // AWS VPC DNS IPv6
		netip.MustParseAddr("fd00:ec2::23"),         // AWS EKS pod identity IPv6
	}
)

// LocalIP reports loopback, RFC 1918 / ULA, link-local unicast and CGNAT (Tailscale)
// addresses; IPv4-mapped IPv6 is unmapped and cloud metadata endpoints are always refused.
func LocalIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if slices.Contains(metadata, a) {
		return false
	}
	if a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// ValidHost accepts a local IP literal or a syntactically valid DNS name (checked again at dial time).
func ValidHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return LocalIP(ip)
	}
	return len(h) <= 253 && hostPattern.MatchString(h)
}

// ParseHost accepts "host" or "host:port" (no scheme, userinfo, path or query);
// IP literals must be local, names are checked again at dial time.
func ParseHost(raw, defaultPort string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	host, port = strings.ToLower(raw), defaultPort
	if h, p, e := net.SplitHostPort(raw); e == nil {
		host, port = strings.ToLower(h), p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}
	n, e := strconv.Atoi(port)
	if !ValidHost(host) || e != nil || n < 1 || n > 65535 {
		return "", "", errors.New("lan: invalid printer host")
	}
	return host, port, nil
}

// ParseBaseURL accepts http(s)://host[:port][/path] without credentials, query or fragment.
func ParseBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || u.Hostname() == "" || !ValidHost(u.Hostname()) {
		return "", errors.New("lan: base URL must be a local http(s) URL without credentials")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", errors.New("lan: invalid base URL port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/"), nil
}

func control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || !LocalIP(net.ParseIP(host)) {
		return ErrNotLocal
	}
	return nil
}

// Dialer refuses non-local peers after DNS resolution (no SSRF through names).
func Dialer() *net.Dialer { return &net.Dialer{Timeout: Timeout, Control: control} }

// HTTPClient never follows redirects (the API key stays on the configured host),
// ignores proxy environment variables and dials only LAN addresses.
func HTTPClient() *http.Client {
	c := StreamHTTPClient()
	c.Timeout = Timeout
	return c
}

// StreamHTTPClient is HTTPClient without the total timeout, for long-lived local
// video bodies (go2rtc fMP4); connect, TLS and response headers stay bounded.
func StreamHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            Dialer().DialContext,
			TLSHandshakeTimeout:    Timeout,
			ResponseHeaderTimeout:  Timeout,
			MaxResponseHeaderBytes: 64 << 10,
			IdleConnTimeout:        30 * time.Second,
			MaxIdleConnsPerHost:    2,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// GetJSON fetches a bounded JSON document. Non-200 responses return their
// status with ErrUnavailable; errors never contain the URL or the key.
func GetJSON(ctx context.Context, c *http.Client, rawURL, apiKey string, out any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxBody))
		return resp.StatusCode, ErrUnavailable
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil || len(b) > MaxBody || json.Unmarshal(b, out) != nil {
		return resp.StatusCode, ErrUnavailable
	}
	return resp.StatusCode, nil
}

// GetBytes fetches a bounded binary payload. Non-200 or oversized responses
// return ErrUnavailable; errors never contain the URL or the key.
func GetBytes(ctx context.Context, c *http.Client, rawURL, apiKey string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxBody))
		return nil, ErrUnavailable
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, ErrUnavailable
	}
	return b, nil
}

// Float drops NaN/Inf/out-of-range readings and rounds to 0.1.
func Float(v *float64, lo, hi float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < lo || *v > hi {
		return nil
	}
	r := math.Round(*v*10) / 10
	return &r
}

// Int drops NaN/Inf/out-of-range readings and rounds to the nearest integer.
func Int(v *float64, lo, hi float64) *int {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < lo || *v > hi {
		return nil
	}
	i := int(math.Round(*v))
	return &i
}

// normalize applies NFKC and drops control/format runes (zero-width joiners
// could otherwise split a secret) without truncating.
func normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, norm.NFKC.String(s))
}

func secretPattern(secrets []string) *regexp.Regexp {
	var alts []string
	for _, s := range secrets {
		if s = normalize(strings.TrimSpace(s)); s != "" {
			alts = append(alts, regexp.QuoteMeta(s))
		}
	}
	if len(alts) == 0 {
		return nil
	}
	return regexp.MustCompile("(?i)" + strings.Join(alts, "|"))
}

// Redact normalizes a printer-provided display string, removes local secrets
// case-insensitively (also full-width or zero-width-split copies) and returns
// it through bridgev1.SanitizeText.
func Redact(s string, secrets ...string) string {
	s = normalize(s)
	if re := secretPattern(secrets); re != nil {
		s = re.ReplaceAllString(s, " ")
	}
	return bridgev1.SanitizeText(s)
}

// ContainsSecret reports whether s holds any secret after normalization (case-insensitive).
func ContainsSecret(s string, secrets ...string) bool {
	re := secretPattern(secrets)
	return re != nil && re.MatchString(normalize(s))
}
