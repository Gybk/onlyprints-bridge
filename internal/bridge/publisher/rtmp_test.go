package publisher

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluenviron/gortmplib"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4/seekablebuffer"
	mp4codecs "github.com/bluenviron/mediacommon/v2/pkg/formats/mp4/codecs"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

var (
	testSPS = []byte{0x67, 0x64, 0x00, 0x0c, 0xac, 0x3b, 0x50, 0xb0, 0x4b, 0x42, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x03, 0x00, 0x3d, 0x08}
	testPPS = []byte{0x68, 0xee, 0x3c, 0x80}
)

func selfSignedTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ingest.test"},
		DNSNames: []string{"ingest.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

type receivedAU struct {
	pts, dts time.Duration
	au       [][]byte
}

type rtmpsServer struct {
	ln       net.Listener
	mu       sync.Mutex
	path     string
	query    string
	tlsVer   uint16
	received []receivedAU
}

func startRTMPS(t *testing.T, cfg *tls.Config) *rtmpsServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &rtmpsServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	return s
}

func (s *rtmpsServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tc := conn.(*tls.Conn)
	if tc.Handshake() != nil {
		return
	}
	sc := &gortmplib.ServerConn{RW: conn}
	if sc.Initialize() != nil || sc.AcceptConn() != nil || !sc.Publish {
		return
	}
	s.mu.Lock()
	s.path, s.query, s.tlsVer = sc.URL.Path, sc.URL.RawQuery, tc.ConnectionState().Version
	s.mu.Unlock()
	r := &gortmplib.Reader{Conn: sc}
	if r.Initialize() != nil {
		return
	}
	for _, tr := range r.Tracks() {
		r.OnDataH264(tr, func(pts, dts time.Duration, au [][]byte) {
			s.mu.Lock()
			s.received = append(s.received, receivedAU{pts, dts, au})
			s.mu.Unlock()
		})
	}
	for r.Read() == nil {
	}
}

func (s *rtmpsServer) snapshot() (string, string, uint16, []receivedAU) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path, s.query, s.tlsVer, append([]receivedAU(nil), s.received...)
}

func buildFMP4(t *testing.T, frames int) []byte {
	t.Helper()
	var out bytes.Buffer
	var ib seekablebuffer.Buffer
	ini := fmp4.Init{Tracks: []*fmp4.InitTrack{{ID: 1, TimeScale: 90000, Codec: &mp4codecs.H264{SPS: testSPS, PPS: testPPS}}}}
	if err := ini.Marshal(&ib); err != nil {
		t.Fatal(err)
	}
	out.Write(ib.Bytes())
	for i := range frames {
		var au [][]byte
		if i%5 == 0 {
			au = [][]byte{{0x65, 0x88, 0x84, byte(i)}}
		} else {
			au = [][]byte{{0x41, 0x9a, 0x02, byte(i)}}
		}
		smp, err := fmp4.NewSampleH264(0, au)
		if err != nil {
			t.Fatal(err)
		}
		smp.Duration = 3000
		var pb seekablebuffer.Buffer
		part := fmp4.Part{SequenceNumber: uint32(i + 1), Tracks: []*fmp4.PartTrack{{ID: 1, BaseTime: uint64(90000 + 3000*i), Samples: []*fmp4.Sample{smp}}}}
		if err := part.Marshal(&pb); err != nil {
			t.Fatal(err)
		}
		out.Write(pb.Bytes())
	}
	return out.Bytes()
}

func TestRTMPPusherFMP4ToRTMPSLoopback(t *testing.T) {
	srvTLS, pool := selfSignedTLS(t)
	srv := startRTMPS(t, srvTLS)
	stream := buildFMP4(t, 90)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("src") != "h2s" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "video/mp4")
		_, _ = w.Write(stream)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer src.Close()

	token := testToken()
	dst := Target{
		URL:       "rtmps://" + srv.ln.Addr().String() + "/p/0123456789abcdef0123456789abcdef?token=" + token,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "ingest.test"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (&RTMPPusher{}).Push(ctx, adapter.VideoSource{URL: src.URL + "/api/stream.mp4?src=h2s", Codec: "h264", Container: adapter.ContainerFMP4}, dst)
	}()
	waitFor(t, "rtmps frames", func() bool { _, _, _, got := srv.snapshot(); return len(got) >= 20 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("push err=%v", err)
	}
	path, query, ver, all := srv.snapshot()
	var got []receivedAU
	for _, a := range all {
		if typ := a.au[len(a.au)-1][0] & 0x1f; typ == 1 || typ == 5 {
			got = append(got, a)
		}
	}
	if path != "/p/0123456789abcdef0123456789abcdef" || query != "token="+token || ver != tls.VersionTLS13 {
		t.Fatalf("publish url path=%q query-ok=%v tls=%x", path, query == "token="+token, ver)
	}
	if got[0].dts != 0 || got[0].au[len(got[0].au)-1][0]&0x1f != 5 {
		t.Fatalf("stream must start at an IDR with zero base: %+v", got[0])
	}
	for i := 1; i < len(got); i++ {
		if step := got[i].dts - got[i-1].dts; step < 33*time.Millisecond || step > 34*time.Millisecond {
			t.Fatalf("dts step %d = %v", i, got[i].dts-got[i-1].dts)
		}
	}
}

func TestRTMPPusherRejectsUntrustedIngestAndRedactsToken(t *testing.T) {
	srvTLS, _ := selfSignedTLS(t)
	srv := startRTMPS(t, srvTLS)
	stream := buildFMP4(t, 3)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(stream) }))
	defer src.Close()
	token := testToken()
	dst := Target{URL: "rtmps://" + srv.ln.Addr().String() + "/p/0123456789abcdef0123456789abcdef?token=" + token,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "ingest.test"}}
	err := (&RTMPPusher{}).Push(context.Background(), adapter.VideoSource{URL: src.URL, Container: adapter.ContainerFMP4}, dst)
	if err == nil {
		t.Fatal("untrusted ingest certificate accepted")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("ingest token leaked into error")
	}
	if _, _, _, got := srv.snapshot(); len(got) != 0 {
		t.Fatal("media reached untrusted server")
	}
	plain := Target{URL: "rtmp://127.0.0.1:1/p/x?token=" + token, TLSConfig: &tls.Config{}}
	if err := (&RTMPPusher{}).Push(context.Background(), adapter.VideoSource{}, plain); err == nil {
		t.Fatal("plain rtmp target accepted")
	}
}

func TestBoxReaderRejectsOversizedBox(t *testing.T) {
	hdr := []byte{0x7f, 0xff, 0xff, 0xff, 'm', 'd', 'a', 't'}
	err := consumeFMP4(context.Background(), bytes.NewReader(hdr), &rtmpSink{})
	if !errors.Is(err, ErrSource) {
		t.Fatalf("err=%v", err)
	}
}

// [B2] the Bridge refuses to publish to an ingest that negotiates below TLS 1.3.
func TestRTMPPusherRequiresTLS13(t *testing.T) {
	srvTLS, pool := selfSignedTLS(t)
	srvTLS.MinVersion, srvTLS.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	srv := startRTMPS(t, srvTLS)
	stream := buildFMP4(t, 3)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(stream) }))
	defer src.Close()
	// Even a caller-supplied config that would allow TLS 1.2 is not honoured.
	dst := Target{URL: "rtmps://" + srv.ln.Addr().String() + "/p/0123456789abcdef0123456789abcdef?token=t",
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "ingest.test"}}
	if err := (&RTMPPusher{}).Push(context.Background(), adapter.VideoSource{URL: src.URL, Container: adapter.ContainerFMP4}, dst); err == nil {
		t.Fatal("TLS 1.2 ingest accepted")
	}
	if path, _, _, _ := srv.snapshot(); path != "" {
		t.Fatal("publish reached a TLS 1.2 ingest")
	}
}
