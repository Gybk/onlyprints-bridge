package lan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type memPins struct {
	mu   sync.Mutex
	pins map[string]string
}

func (m *memPins) GetOrPut(key, pinHex string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pins == nil {
		m.pins = map[string]string{}
	}
	if got, ok := m.pins[key]; ok {
		return got, false, nil
	}
	m.pins[key] = pinHex
	return pinHex, true, nil
}

func testSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startMockFTPS(t *testing.T, files map[string][]byte, requireResume bool) (port string, swapCert func(tls.Certificate), closeFn func()) {
	t.Helper()
	var certMu sync.RWMutex
	cert := testSelfSignedCert(t)
	// Fixed session ticket key so TLS 1.2/1.3 resumption works across connections.
	var ticketKey [32]byte
	if _, err := rand.Read(ticketKey[:]); err != nil {
		t.Fatal(err)
	}
	srvCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: false,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			certMu.RLock()
			defer certMu.RUnlock()
			c := cert
			return &c, nil
		},
	}
	srvCfg.SetSessionTicketKeys([][32]byte{ticketKey})

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ = net.SplitHostPort(ln.Addr().String())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockFTPSConn(t, c, srvCfg, files, requireResume)
		}
	}()

	return port, func(next tls.Certificate) {
			certMu.Lock()
			cert = next
			certMu.Unlock()
		}, func() {
			_ = ln.Close()
			<-done
		}
}

func serveMockFTPSConn(t *testing.T, ctrl net.Conn, srvCfg *tls.Config, files map[string][]byte, requireResume bool) {
	t.Helper()
	defer ctrl.Close()
	_, _ = io.WriteString(ctrl, "220 mock-bambu FTPS\r\n")
	sc := bufio.NewScanner(ctrl)

	var dataLn net.Listener
	defer func() {
		if dataLn != nil {
			_ = dataLn.Close()
		}
	}()

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "USER "):
			_, _ = io.WriteString(ctrl, "331 password\r\n")
		case strings.HasPrefix(upper, "PASS "):
			if strings.TrimSpace(line[5:]) == "secret" {
				_, _ = io.WriteString(ctrl, "230 ok\r\n")
			} else {
				_, _ = io.WriteString(ctrl, "530 denied\r\n")
			}
		case upper == "PBSZ 0" || upper == "PROT P" || upper == "TYPE I":
			_, _ = io.WriteString(ctrl, "200 ok\r\n")
		case upper == "PASV":
			if dataLn != nil {
				_ = dataLn.Close()
			}
			var err error
			dataLn, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				_, _ = io.WriteString(ctrl, "425 fail\r\n")
				return
			}
			p := dataLn.Addr().(*net.TCPAddr).Port
			// Intentionally return a bogus external IP to verify anti-SSRF ignoring PASV IP.
			_, _ = fmt.Fprintf(ctrl, "227 Entering Passive Mode (198,51,100,99,%d,%d)\r\n", p/256, p%256)
		case strings.HasPrefix(upper, "RETR "):
			target := strings.TrimSpace(line[5:])
			payload, ok := files[target]
			if !ok {
				if dataLn != nil {
					_ = dataLn.Close()
					dataLn = nil
				}
				_, _ = io.WriteString(ctrl, "550 not found\r\n")
				continue
			}
			sendData(ctrl, dataLn, srvCfg, payload, requireResume)
			dataLn = nil
		case strings.HasPrefix(upper, "CWD "):
			_, _ = io.WriteString(ctrl, "250 directory changed\r\n")
		case strings.HasPrefix(upper, "NLST"):
			var buf bytes.Buffer
			for k := range files {
				if strings.HasPrefix(k, "/cache/") {
					buf.WriteString(strings.TrimPrefix(k, "/cache/") + "\r\n")
				}
			}
			sendData(ctrl, dataLn, srvCfg, buf.Bytes(), requireResume)
			dataLn = nil
		case strings.HasPrefix(upper, "LIST"):
			var buf bytes.Buffer
			for k := range files {
				if strings.HasPrefix(k, "/cache/") {
					buf.WriteString("-rw-r--r-- 1 root root 11 Dec 15 19:50 " + strings.TrimPrefix(k, "/cache/") + "\r\n")
				}
			}
			sendData(ctrl, dataLn, srvCfg, buf.Bytes(), requireResume)
			dataLn = nil
		case upper == "QUIT":
			_, _ = io.WriteString(ctrl, "221 bye\r\n")
			return
		default:
			_, _ = io.WriteString(ctrl, "502 unsupported\r\n")
		}
	}
}

func sendData(ctrl net.Conn, dataLn net.Listener, srvCfg *tls.Config, payload []byte, requireResume bool) {
	if dataLn == nil {
		_, _ = io.WriteString(ctrl, "425 no pasv\r\n")
		return
	}
	defer dataLn.Close()
	raw, err := dataLn.Accept()
	if err != nil {
		_, _ = io.WriteString(ctrl, "425 accept fail\r\n")
		return
	}
	_, _ = io.WriteString(ctrl, "150 Opening BINARY TLS data connection\r\n")
	tc := tls.Server(raw, srvCfg)
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		_, _ = io.WriteString(ctrl, "425 tls fail\r\n")
		return
	}
	if requireResume && !tc.ConnectionState().DidResume {
		_ = tc.Close()
		_, _ = io.WriteString(ctrl, "450 TLS session resumption required\r\n")
		return
	}
	_, _ = tc.Write(payload)
	_ = tc.Close()
	_, _ = io.WriteString(ctrl, "226 Transfer complete\r\n")
}

func TestFTPSDownloadFirstResumeTOFUAndNLST(t *testing.T) {
	files := map[string][]byte{
		"/cache/My_Bench_v2.gcode.3mf": []byte("PK-3MF-DATA"),
	}
	port, swapCert, closeFn := startMockFTPS(t, files, true)
	defer closeFn()

	pins := &memPins{}
	cfg := FTPSConfig{
		Host:     "127.0.0.1",
		Port:     port,
		User:     "bblp",
		Password: "secret",
		PinKey:   FTPSPinKey("main"),
		Pins:     pins,
		Timeout:  5 * time.Second,
	}

	// Candidate miss falls back to NLST /cache fuzzy hint match.
	name, got, err := FTPSDownloadFirst(context.Background(), cfg, []string{"/missing.3mf"}, []string{"My_Bench"}, 1024)
	if err != nil {
		t.Fatalf("FTPSDownloadFirst: %v", err)
	}
	if name != "My_Bench_v2.gcode.3mf" || string(got) != "PK-3MF-DATA" {
		t.Fatalf("got (%q, %q), want My_Bench_v2.gcode.3mf", name, got)
	}

	// Cap check.
	if _, _, err := FTPSDownloadFirst(context.Background(), cfg, []string{"/cache/My_Bench_v2.gcode.3mf"}, nil, 4); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable over cap, got %v", err)
	}

	// SPKI pin mismatch must fail closed with FTPSStageError{Stage: "tls_pin"}.
	swapCert(testSelfSignedCert(t))
	_, _, err = FTPSDownloadFirst(context.Background(), cfg, []string{"/cache/My_Bench_v2.gcode.3mf"}, nil, 1024)
	var fe *FTPSStageError
	if !errors.Is(err, ErrUnavailable) || !errors.As(err, &fe) || fe.Stage != "tls_pin" {
		t.Fatalf("expected FTPSStageError(tls_pin) after cert rotation, got %v (%+v)", err, fe)
	}
}

func TestParseDirEntriesLISTAndTokenOverlap(t *testing.T) {
	raw := []byte("total 16\r\ndrwxr-xr-x 2 root root 4096 Dec 15 19:00 sub\r\n-rw-r--r-- 1 root root 1024 Dec 15 19:50 Dragon Head v2.gcode.3mf\r\n-rw-r--r-- 1 root root 12 Dec 15 19:50 test.txt\r\n")
	got := parseDirEntries("/cache", raw, true)
	if len(got) != 1 || got[0] != "/cache/Dragon Head v2.gcode.3mf" {
		t.Fatalf("parseDirEntries = %v", got)
	}
	ranked := rank3MFCandidates(got, []string{"Dragon_Head_plate_1"}, false)
	if len(ranked) != 1 || ranked[0] != "/cache/Dragon Head v2.gcode.3mf" {
		t.Fatalf("rank3MFCandidates = %v", ranked)
	}
}

func TestGetBytesCapsAndRejectsNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "k123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("0123456789"))
	}))
	defer srv.Close()

	c := HTTPClient()
	b, err := GetBytes(context.Background(), c, srv.URL, "k123", 10)
	if err != nil || string(b) != "0123456789" {
		t.Fatalf("GetBytes: b=%q err=%v", b, err)
	}
	if _, err := GetBytes(context.Background(), c, srv.URL, "k123", 5); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable over cap, got %v", err)
	}
	if _, err := GetBytes(context.Background(), c, srv.URL, "bad", 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on 401, got %v", err)
	}
}
