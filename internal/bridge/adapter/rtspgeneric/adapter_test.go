package rtspgeneric

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "printer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// camera serves TLS handshakes with a swappable certificate.
func camera(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }})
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
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestTOFUSPKIPinning(t *testing.T) {
	dir := t.TempDir()
	pins, err := NewFilePinStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	addr := camera(t, &cert)
	a, err := New(Config{LocalRef: "h2s", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://bblp:secret@" + addr + "/streaming/live/1", Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	src, err := a.VideoSource(ctx)
	if err != nil || src.TLSConfig == nil || src.Container != adapter.ContainerRTSP {
		t.Fatal("first use must pin and succeed", err)
	}
	first, ok, _ := pins.Get("h2s")
	if !ok || len(first) != 64 {
		t.Fatal("pin not persisted")
	}
	if fi, err := os.Stat(filepath.Join(dir, "spki_pins.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("pin file must be 0600", err)
	}
	if _, err := a.VideoSource(ctx); err != nil {
		t.Fatal("same key rejected", err)
	}

	cert = selfSigned(t) // camera key changes (MITM or factory reset)
	if _, err := a.VideoSource(ctx); !errors.Is(err, ErrSPKIMismatch) {
		t.Fatal("changed SPKI must stop streaming", err)
	}
	if pin, _, _ := pins.Get("h2s"); pin != first {
		t.Fatal("mismatch silently re-pinned")
	}
	pending := a.PendingSPKI()
	if pending == "" || pending == first {
		t.Fatal("observed key not exposed for local confirmation")
	}
	// The live TLS config used by the RTSP client enforces the pin too.
	conn, err := tls.Dial("tcp", addr, a.TLSConfig())
	if err == nil {
		conn.Close()
		t.Fatal("RTSPS client accepted unpinned key")
	}
	if err := a.ConfirmSPKI(pending); err != nil {
		t.Fatal(err)
	}
	if _, err := a.VideoSource(ctx); err != nil {
		t.Fatal("confirmed key rejected", err)
	}
	if strings.Contains(a.String(), "secret") {
		t.Fatal("String leaks camera credentials")
	}
}

func TestConfigValidation(t *testing.T) {
	for _, cfg := range []Config{
		{LocalRef: "h2s", Vendor: "bambu", RTSPURL: "http://192.0.2.10/stream"},
		{LocalRef: "../x", Vendor: "bambu", RTSPURL: "rtsp://192.0.2.10/stream"},
		{LocalRef: "h2s", Vendor: "Bambu Lab", RTSPURL: "rtsp://192.0.2.10/stream"},
		{LocalRef: "h2s", Vendor: "bambu", RTSPURL: "rtsps://192.0.2.10/stream"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	a, err := New(Config{LocalRef: "cam", Vendor: "generic", RTSPURL: "rtsp://192.168.0.10/stream"})
	if err != nil {
		t.Fatal(err)
	}
	src, err := a.VideoSource(context.Background())
	if err != nil || src.TLSConfig != nil || src.Codec != "h264" {
		t.Fatal(err, src)
	}
	if _, err := a.Telemetry(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal("generic camera must not invent telemetry")
	}
	if res, _ := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: "blink_chamber_light"}); res.Status != "rejected" {
		t.Fatal("generic camera executed a hardware action")
	}
}

func TestCorruptPinStoreFailsClosed(t *testing.T) {
	for name, content := range map[string]string{
		"truncated json": `{"h2s":"ab`,
		"not an object":  `[1,2,3]`,
		"bad pin":        `{"h2s":"not-hex"}`,
		"null":           `null`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "spki_pins.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			pins, err := NewFilePinStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			cert := selfSigned(t)
			addr := camera(t, &cert)
			a, err := New(Config{LocalRef: "h2s", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://" + addr + "/x", Pins: pins})
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.VideoSource(context.Background())
			if !errors.Is(err, ErrPinStoreCorrupt) || !errors.Is(err, adapter.ErrConfirmationRequired) {
				t.Fatalf("corrupt store must fail closed, got %v", err)
			}
			if err := a.ConfirmSPKI(strings.Repeat("ab", 32)); err == nil {
				t.Fatal("corrupt store overwritten by confirm")
			}
			got, _ := os.ReadFile(path)
			if string(got) != content {
				t.Fatal("corrupt store was overwritten as TOFU")
			}
		})
	}
}

// [B6] TOFU is atomic across adapters and stores sharing one endpoint key.
func TestGetOrPutIsAtomic(t *testing.T) {
	dir := t.TempDir()
	stores := make([]*FilePinStore, 4)
	for i := range stores {
		s, err := NewFilePinStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = s
	}
	results := make(chan string, 32)
	created := make(chan bool, 32)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pin := fmt.Sprintf("%064x", i+1)
			stored, c, err := stores[i%len(stores)].GetOrPut("cam", pin)
			if err != nil {
				t.Error(err)
			}
			results <- stored
			created <- c
		}()
	}
	wg.Wait()
	close(results)
	close(created)
	first := ""
	for r := range results {
		if first == "" {
			first = r
		}
		if r != first {
			t.Fatal("two different first pins observed")
		}
	}
	n := 0
	for c := range created {
		if c {
			n++
		}
	}
	if pin, _, _ := stores[0].Get("cam"); n != 1 || pin != first {
		t.Fatal("first pin overwritten", n)
	}
}

func TestConfirmOnlyPendingKeyAndLocalHost(t *testing.T) {
	pins, _ := NewFilePinStore(t.TempDir())
	cert := selfSigned(t)
	addr := camera(t, &cert)
	a, err := New(Config{LocalRef: "h2s", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://" + addr + "/x", Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ConfirmSPKI(strings.Repeat("ab", 32)); err == nil {
		t.Fatal("confirmed a key nobody presented")
	}
	if _, err := a.VideoSource(context.Background()); err != nil {
		t.Fatal(err)
	}
	cert = selfSigned(t)
	if _, err := a.VideoSource(context.Background()); !errors.Is(err, ErrSPKIMismatch) {
		t.Fatal(err)
	}
	if err := a.ConfirmSPKI(strings.Repeat("cd", 32)); err == nil {
		t.Fatal("confirmed a key other than the pending one")
	}
	if err := a.ConfirmSPKI(a.PendingSPKI()); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"8.8.8.8", "169.254.169.254", "[::ffff:169.254.169.254]", "100.100.100.200"} {
		if _, err := New(Config{LocalRef: "c", Vendor: "bambu", RTSPURL: "rtsp://" + host + ":554/x"}); err == nil {
			t.Errorf("non-local camera host %s accepted", host)
		}
	}
}

func TestFailedHandshakeDoesNotPin(t *testing.T) {
	pins, err := NewFilePinStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	addr := camera(t, &cert)
	a, err := New(Config{LocalRef: "lab", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://" + addr + "/camera", Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	cfg, key := a.TLSConfig(), "lab"
	cfg.MinVersion = tls.VersionTLS13
	verify := cfg.VerifyConnection
	abort := errors.New("abort after pin check")
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		return abort
	}
	if c, err := tls.Dial("tcp", addr, cfg); !errors.Is(err, abort) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("handshake did not reach pin check: %v", err)
	}
	if _, ok, err := pins.Get(key); err != nil || ok {
		t.Fatalf("failed handshake pinned: %v %v", ok, err)
	}
}

func TestVideoSourceRequiresPinOnActualDial(t *testing.T) {
	dir := t.TempDir()
	pins, err := NewFilePinStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	addr := camera(t, &cert)
	a, err := New(Config{LocalRef: "lab", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://" + addr + "/camera", Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	src, err := a.VideoSource(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(dir, "spki_pins.json")); err != nil {
		t.Fatal(err)
	}
	if c, err := tls.Dial("tcp", addr, src.TLSConfig); err == nil {
		c.Close()
		t.Fatal("live camera accepted missing pin after preflight")
	}
}

type racingPins struct{ PinStore }

func (p racingPins) Get(key string) (string, bool, error) {
	// Simulate another session winning TOFU before this handshake finishes.
	return "", false, p.Put(key, strings.Repeat("a", 64))
}

func TestConcurrentFirstPinMismatch(t *testing.T) {
	pins, err := NewFilePinStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t)
	addr := camera(t, &cert)
	a, err := New(Config{LocalRef: "lab", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://" + addr + "/camera", Pins: racingPins{pins}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.VideoSource(t.Context()); !errors.Is(err, ErrSPKIMismatch) {
		t.Fatalf("lost TOFU race: %v", err)
	}
}
