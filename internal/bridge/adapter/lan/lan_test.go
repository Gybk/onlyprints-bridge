package lan

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.50.5", "169.254.1.1", "100.100.1.1", "::1", "fd00::5", "fe80::1"} {
		if !LocalIP(net.ParseIP(s)) {
			t.Errorf("%s must be local", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "0.0.0.0", "224.0.0.1", "2001:4860:4860::8888", "::", "100.128.0.1"} {
		if LocalIP(net.ParseIP(s)) {
			t.Errorf("%s must not be local", s)
		}
	}
}

func TestParseHost(t *testing.T) {
	for in, want := range map[string]string{"192.168.1.20": "192.168.1.20:8883", "printer.local": "printer.local:8883", "printer": "printer:8883", "10.0.0.2:1883": "10.0.0.2:1883", "fd00::2": "[fd00::2]:8883", "[fd00::2]:9": "[fd00::2]:9"} {
		host, port, err := ParseHost(in, "8883")
		if err != nil || net.JoinHostPort(host, port) != want {
			t.Errorf("%q -> %s:%s %v", in, host, port, err)
		}
	}
	for _, in := range []string{"", "mqtts://10.0.0.2", "u:p@10.0.0.2", "10.0.0.2/x", "8.8.8.8", "10.0.0.2:0", "10.0.0.2:99999", "bad_host!", "a b", "10.0.0.2?x"} {
		if _, _, err := ParseHost(in, "8883"); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestParseBaseURL(t *testing.T) {
	for in, want := range map[string]string{"http://192.168.1.5": "http://192.168.1.5", "http://voron.local:7125/": "http://voron.local:7125", "https://octopi/octo/": "https://octopi/octo"} {
		if got, err := ParseBaseURL(in); err != nil || got != want {
			t.Errorf("%q -> %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "ftp://10.0.0.1", "file:///etc/passwd", "http://u:p@10.0.0.1", "http://10.0.0.1/?a=1", "http://10.0.0.1/#x", "http://8.8.8.8", "//10.0.0.1", "http://"} {
		if _, err := ParseBaseURL(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestDialerRefusesPublicAddress(t *testing.T) {
	_, err := Dialer().DialContext(context.Background(), "tcp", "1.1.1.1:80")
	if !errors.Is(err, ErrNotLocal) {
		t.Fatal("public dial allowed", err)
	}
}

func TestGetJSONNoRedirectAndLimit(t *testing.T) {
	var leaked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Add(1)
		}
		w.Write([]byte(`{}`))
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
		case "/big":
			w.Write([]byte(`{"a":"` + strings.Repeat("x", MaxBody) + `"}`))
		default:
			w.Write([]byte(`{"a":"b"}`))
		}
	}))
	defer srv.Close()
	c := HTTPClient()
	var out map[string]string
	if _, err := GetJSON(context.Background(), c, srv.URL+"/redirect", "SECRETKEY", &out); err == nil || strings.Contains(err.Error(), "SECRETKEY") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("redirect followed or leaky error", err)
	}
	if leaked.Load() != 0 {
		t.Fatal("X-Api-Key leaked through redirect")
	}
	if _, err := GetJSON(context.Background(), c, srv.URL+"/big", "", &out); err == nil {
		t.Fatal("oversized body accepted")
	}
	if code, err := GetJSON(context.Background(), c, srv.URL+"/ok", "k", &out); err != nil || code != 200 || out["a"] != "b" {
		t.Fatal(code, err)
	}
}

func TestBounds(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	if Float(f(math.NaN()), 0, 1) != nil || Float(f(math.Inf(1)), 0, 1e9) != nil || Float(f(-1), 0, 10) != nil || Float(nil, 0, 1) != nil {
		t.Fatal("invalid float accepted")
	}
	if v := Float(f(215.44), -50, 600); v == nil || *v != 215.4 {
		t.Fatal(v)
	}
	if Int(f(101), 0, 100) != nil || Int(f(math.NaN()), 0, 100) != nil {
		t.Fatal("invalid int accepted")
	}
	if v := Int(f(41.6), 0, 100); v == nil || *v != 42 {
		t.Fatal(v)
	}
}

// [B1] cloud metadata endpoints are refused before any "local" rule, also IPv4-mapped and after DNS.
func TestCloudMetadataRefused(t *testing.T) {
	for _, s := range []string{"169.254.169.254", "169.254.169.253", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "fd00:00c1::a9fe:a9fe",
		"::ffff:169.254.169.254", "::ffff:100.100.100.200", "::ffff:a9fe:a9fe"} {
		if LocalIP(net.ParseIP(s)) {
			t.Errorf("%s must be refused", s)
		}
		host := s
		if strings.Contains(s, ":") {
			host = "[" + s + "]"
		}
		if _, _, err := ParseHost(host, "80"); err == nil {
			t.Errorf("host %s accepted", s)
		}
		if _, err := ParseBaseURL("http://" + host + "/"); err == nil {
			t.Errorf("base URL %s accepted", s)
		}
		// Dial-time check sees the resolved address of a DNS name.
		if err := control("tcp", net.JoinHostPort(s, "80"), nil); !errors.Is(err, ErrNotLocal) {
			t.Errorf("resolved %s allowed at dial: %v", s, err)
		}
	}
	if !LocalIP(net.ParseIP("::ffff:192.168.1.5")) || !LocalIP(net.ParseIP("169.254.1.1")) {
		t.Fatal("mapped private / plain link-local must stay local")
	}
	if err := control("tcp", "127.0.0.1:80", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRedactNormalizesFirst(t *testing.T) {
	const serial = "01P00A391800123"
	for _, in := range []string{"job " + serial, "job " + strings.ToLower(serial), "job ０１Ｐ００Ａ３９１８００１２３", "job 01P00A39​1800123", "at 192.168.50.50 now"} {
		out := Redact(in, serial, "192.168.50.50")
		if strings.Contains(strings.ToLower(out), strings.ToLower(serial)) || strings.Contains(out, "192.168") || strings.Contains(out, "391800") {
			t.Errorf("%q -> %q", in, out)
		}
	}
	if !ContainsSecret("Ref-０１Ｐ００Ａ３９１８００１２３", serial) || ContainsSecret("benchy", serial) {
		t.Fatal("ContainsSecret wrong")
	}
}

func TestRedactIPAddresses(t *testing.T) {
	for _, ip := range []string{"[fd00::1]:7125", "fe80::1%eth0", "fd00::5", "1.2.3.4", "::ffff:10.1.2.3", "１２７.０.０.１:90", "ｆｄ00:\u200b:1", "2001:db8::1"} {
		if got := Redact("job " + ip + " done"); got != "job done" {
			t.Errorf("%q leaked as %q", ip, got)
		}
	}
}

func TestRedactIPv6BeforeColon(t *testing.T) {
	for input, want := range map[string]string{
		"err fd00::5: refused": "err refused",
		"ip=fe80::1:":          "",
		"err fd00:: refused":   "err refused",
		"err fd00::: refused":  "err refused",
	} {
		if got := Redact(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}
