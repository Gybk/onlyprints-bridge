package publisher

import (
	"context"
	"crypto/tls"
	"sync"
	"testing"
	"time"

	"github.com/bluenviron/gortsplib/v5"
	"github.com/bluenviron/gortsplib/v5/pkg/base"
	"github.com/bluenviron/gortsplib/v5/pkg/description"
	"github.com/bluenviron/gortsplib/v5/pkg/format"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

type recSink struct {
	mu  sync.Mutex
	aus [][][]byte
}

func (r *recSink) write(_, _ time.Duration, au [][]byte) error {
	r.mu.Lock()
	r.aus = append(r.aus, au)
	r.mu.Unlock()
	return nil
}

// [B8] an IDR without in-band SPS/PPS gets the SDP parameters prepended instead of being dropped.
func TestRTSPFeedUsesOutOfBandParams(t *testing.T) {
	sink := &recSink{}
	feed := &rtspFeed{sps: testSPS, pps: testPPS, clock: 90000, sink: sink}
	idr := [][]byte{{0x65, 0x88, 0x84, 0x00}}
	if err := feed.handle(0, idr); err != nil {
		t.Fatal(err)
	}
	if err := feed.handle(3000, [][]byte{{0x41, 0x9a, 0x02, 0x01}}); err != nil {
		t.Fatal(err)
	}
	if len(sink.aus) != 2 {
		t.Fatalf("got %d AUs, want 2 (IDR must not be dropped)", len(sink.aus))
	}
	first := sink.aus[0]
	if len(first) != 3 || first[0][0]&0x1f != 7 || first[1][0]&0x1f != 8 || first[2][0]&0x1f != 5 {
		t.Fatalf("IDR not prefixed with SDP SPS/PPS: %x", first)
	}
}

type rtspHandler struct {
	stream *gortsplib.ServerStream
	play   chan struct{}
	once   sync.Once
}

func (h *rtspHandler) OnDescribe(*gortsplib.ServerHandlerOnDescribeCtx) (*base.Response, *gortsplib.ServerStream, error) {
	return &base.Response{StatusCode: base.StatusOK}, h.stream, nil
}

func (h *rtspHandler) OnSetup(*gortsplib.ServerHandlerOnSetupCtx) (*base.Response, *gortsplib.ServerStream, error) {
	return &base.Response{StatusCode: base.StatusOK}, h.stream, nil
}

func (h *rtspHandler) OnPlay(*gortsplib.ServerHandlerOnPlayCtx) (*base.Response, error) {
	h.once.Do(func() { close(h.play) })
	return &base.Response{StatusCode: base.StatusOK}, nil
}

// [B8] end-to-end RTSP -> RTMPS streamcopy for a camera that sends SPS/PPS only in the SDP.
func TestRTMPPusherRTSPOutOfBandSPSPPS(t *testing.T) {
	h := &rtspHandler{play: make(chan struct{})}
	srv := &gortsplib.Server{Handler: h, RTSPAddress: "127.0.0.1:0"}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	forma := &format.H264{PayloadTyp: 96, PacketizationMode: 1, SPS: testSPS, PPS: testPPS}
	medi := &description.Media{Type: description.MediaTypeVideo, Formats: []format.Format{forma}}
	h.stream = &gortsplib.ServerStream{Server: srv, Desc: &description.Session{Medias: []*description.Media{medi}}}
	if err := h.stream.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer h.stream.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-h.play:
		case <-stop:
			return
		}
		enc, err := forma.CreateEncoder()
		if err != nil {
			return
		}
		for i := 0; ; i++ {
			au := [][]byte{{0x41, 0x9a, 0x02, byte(i)}}
			if i%15 == 0 {
				au = [][]byte{{0x65, 0x88, 0x84, byte(i)}} // IDR without SPS/PPS
			}
			pkts, err := enc.Encode(au)
			if err != nil {
				return
			}
			for _, p := range pkts {
				p.Timestamp = uint32(3000 * i)
				_ = h.stream.WritePacketRTP(medi, p)
			}
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()

	srvTLS, pool := selfSignedTLS(t)
	rtmps := startRTMPS(t, srvTLS)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (&RTMPPusher{}).Push(ctx,
			adapter.VideoSource{URL: "rtsp://" + srv.NetListener().Addr().String() + "/cam", Codec: "h264", Container: adapter.ContainerRTSP},
			Target{URL: "rtmps://" + rtmps.ln.Addr().String() + "/p/0123456789abcdef0123456789abcdef?token=t", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "ingest.test"}})
	}()
	waitFor(t, "IDR frames over RTMPS", func() bool {
		_, _, _, got := rtmps.snapshot()
		idr := 0
		for _, a := range got {
			for _, n := range a.au {
				if n[0]&0x1f == 5 {
					idr++
				}
			}
		}
		return idr >= 2
	})
	cancel()
	<-done
}
