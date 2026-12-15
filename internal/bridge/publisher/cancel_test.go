package publisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluenviron/gortmplib"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4/seekablebuffer"
	mp4codecs "github.com/bluenviron/mediacommon/v2/pkg/formats/mp4/codecs"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// stalledRTMPS accepts one publisher and then never reads, so the client's
// socket writes block once kernel buffers fill.
func stalledRTMPS(t *testing.T, cfg *tls.Config) (string, *atomic.Bool) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	accepted := &atomic.Bool{}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				sc := &gortmplib.ServerConn{RW: conn}
				if sc.Initialize() != nil || sc.AcceptConn() != nil || sc.AcceptAction() != nil {
					return
				}
				accepted.Store(true)
				<-done
			}()
		}
	}()
	return ln.Addr().String(), accepted
}

func bigFMP4(t *testing.T, frames, size int) []byte {
	t.Helper()
	var out bytes.Buffer
	var ib seekablebuffer.Buffer
	ini := fmp4.Init{Tracks: []*fmp4.InitTrack{{ID: 1, TimeScale: 90000, Codec: &mp4codecs.H264{SPS: testSPS, PPS: testPPS}}}}
	if err := ini.Marshal(&ib); err != nil {
		t.Fatal(err)
	}
	out.Write(ib.Bytes())
	payload := bytes.Repeat([]byte{0xaa}, size)
	for i := range frames {
		nalu := append([]byte{0x41, 0x9a}, payload...)
		if i == 0 {
			nalu[0] = 0x65
		}
		smp, err := fmp4.NewSampleH264(0, [][]byte{nalu})
		if err != nil {
			t.Fatal(err)
		}
		smp.Duration = 3000
		var pb seekablebuffer.Buffer
		part := fmp4.Part{SequenceNumber: uint32(i + 1), Tracks: []*fmp4.PartTrack{{ID: 1, BaseTime: uint64(3000 * i), Samples: []*fmp4.Sample{smp}}}}
		if err := part.Marshal(&pb); err != nil {
			t.Fatal(err)
		}
		out.Write(pb.Bytes())
	}
	return out.Bytes()
}

func bigSource(t *testing.T) *httptest.Server {
	t.Helper()
	stream := bigFMP4(t, 96, 256<<10)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(stream) }))
	t.Cleanup(src.Close)
	return src
}

type fmp4Adapter struct{ url string }

func (a fmp4Adapter) LocalRef() string       { return "printer-1" }
func (a fmp4Adapter) Vendor() string         { return "test" }
func (a fmp4Adapter) Model() string          { return "test" }
func (a fmp4Adapter) Capabilities() []string { return nil }
func (a fmp4Adapter) VideoSource(context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{URL: a.url, Codec: "h264", Container: adapter.ContainerFMP4}, nil
}
func (a fmp4Adapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return nil, adapter.ErrUnsupported
}
func (a fmp4Adapter) ExecuteAction(context.Context, adapter.ActionRequest) (*adapter.ActionResult, error) {
	return nil, adapter.ErrUnsupported
}

// [B7] cancelling the publication context closes a write-blocked RTMPS socket at once.
func TestPushCancelUnblocksStalledWrite(t *testing.T) {
	srvTLS, pool := selfSignedTLS(t)
	addr, accepted := stalledRTMPS(t, srvTLS)
	src := bigSource(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (&RTMPPusher{}).Push(ctx, adapter.VideoSource{URL: src.URL, Container: adapter.ContainerFMP4},
			Target{URL: "rtmps://" + addr + "/p/0123456789abcdef0123456789abcdef?token=t", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "ingest.test"}})
	}()
	waitFor(t, "publisher accepted", accepted.Load)
	select {
	case err := <-done:
		t.Fatalf("push returned before cancel (server never reads): %v", err)
	case <-time.After(700 * time.Millisecond):
	}
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel did not unblock the stalled RTMPS write within 1s")
	}
	if el := time.Since(start); el >= time.Second {
		t.Fatalf("took %v", el)
	}
}

// [B7] the 15 s lease watchdog stops a write-blocked publication in under 1 s.
func TestLeaseExpiryUnblocksStalledWrite(t *testing.T) {
	srvTLS, pool := selfSignedTLS(t)
	addr, accepted := stalledRTMPS(t, srvTLS)
	src := bigSource(t)
	f := newCmdFixture(t)
	clock := &testClock{t: f.now}
	v := f.verifier(memDedup{})
	v.Now = clock.Now
	ctl, err := New(Options{Adapters: []adapter.PrinterAdapter{fmp4Adapter{url: src.URL}}, Pusher: &RTMPPusher{}, Verifier: v,
		Now: clock.Now, IngestTLS: &tls.Config{RootCAs: pool}})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Stop()
	p := f.start()
	p.IngestEndpoint = "rtmps://" + addr
	if err := ctl.HandleCommand(f.sign(t, f.sk, "OnlyPrints-v2/command", f.kid, p)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "publisher accepted", accepted.Load)
	time.Sleep(700 * time.Millisecond)
	if _, _, ok := ctl.Active(); !ok {
		t.Fatal("publication ended before lease expiry")
	}
	clock.Advance(DefaultLease + time.Second)
	start := time.Now()
	if !ctl.CheckLease() {
		t.Fatal("lease not expired")
	}
	if el := time.Since(start); el >= time.Second {
		t.Fatalf("lease stop took %v", el)
	}
	if _, _, ok := ctl.Active(); ok {
		t.Fatal("still active")
	}
}
