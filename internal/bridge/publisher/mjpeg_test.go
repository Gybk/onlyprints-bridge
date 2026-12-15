package publisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4/seekablebuffer"
	mp4codecs "github.com/bluenviron/mediacommon/v2/pkg/formats/mp4/codecs"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
)

func TestCopyMJPEGFrames(t *testing.T) {
	frame1 := []byte{0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02, 0xff, 0xd9}
	frame2 := []byte{0xff, 0xd8, 0xff, 0xdb, 0x03, 0x04, 0xff, 0xd9}
	body := bytes.Join([][]byte{
		[]byte("--frame\r\nContent-Type: text/plain\r\n\r\nignored\r\n"),
		[]byte("--frame\r\nContent-Type: image/jpeg\r\n\r\n"), frame1, []byte("\r\n"),
		[]byte("--frame\r\nContent-Type: image/jpeg\r\n\r\n"), frame2, []byte("\r\n"),
		[]byte("--frame--\r\n"),
	}, nil)

	var out bytes.Buffer
	err := copyMJPEGFrames(context.Background(), "multipart/x-mixed-replace; boundary=--frame", bytes.NewReader(body), &out)
	if err != nil {
		t.Fatalf("copyMJPEGFrames failed: %v", err)
	}
	want := append(append([]byte(nil), frame1...), frame2...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("got %x, want %x", out.Bytes(), want)
	}
}

func TestHelperFFmpeg(t *testing.T) {
	if os.Getenv("OP_FFMPEG_HELPER") != "1" {
		return
	}
	// Drain at least one JPEG SOI from stdin before emitting H.264 fMP4.
	buf := make([]byte, 4096)
	n, _ := os.Stdin.Read(buf)
	if n < 2 || buf[0] != 0xff || buf[1] != 0xd8 {
		os.Exit(2)
	}
	go func() { _, _ = io.Copy(io.Discard, os.Stdin) }()

	ini := fmp4.Init{Tracks: []*fmp4.InitTrack{{ID: 1, TimeScale: 90000, Codec: &mp4codecs.H264{SPS: testSPS, PPS: testPPS}}}}
	var hdr seekablebuffer.Buffer
	_ = ini.Marshal(&hdr)
	_, _ = os.Stdout.Write(hdr.Bytes())

	idr := []byte{0x65, 0x88, 0x84, 0x21}
	pframe := []byte{0x41, 0x9a, 0x01}
	for i := range 25 {
		nalu := pframe
		if i%10 == 0 {
			nalu = idr
		}
		smp, _ := fmp4.NewSampleH264(0, [][]byte{nalu})
		parts := fmp4.Parts{{SequenceNumber: uint32(i + 1), Tracks: []*fmp4.PartTrack{{ID: 1, BaseTime: uint64(i * 3000), Samples: []*fmp4.Sample{smp}}}}}
		var seg seekablebuffer.Buffer
		_ = parts.Marshal(&seg)
		_, _ = os.Stdout.Write(seg.Bytes())
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(0)
}

func TestPushMJPEGLoopback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell wrapper helper test runs on POSIX CI")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "fake-ffmpeg.sh")
	script := "#!/bin/sh\nexport OP_FFMPEG_HELPER=1\nexec \"" + exe + "\" -test.run=^TestHelperFFmpeg$\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	frame := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0xff, 0xd9}
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
		for {
			if _, err := w.Write([]byte("--frame\r\nContent-Type: image/jpeg\r\n\r\n")); err != nil {
				return
			}
			_, _ = w.Write(frame)
			_, _ = w.Write([]byte("\r\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}))
	defer src.Close()

	srvTLS, pool := selfSignedTLS(t)
	srv := startRTMPS(t, srvTLS)
	defer srv.ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := &RTMPPusher{
		FFmpegPath: func(context.Context) (string, error) { return wrapper, nil },
	}
	dst := Target{
		URL:       "rtmps://" + srv.ln.Addr().String() + "/p/0123456789abcdef0123456789abcdef?token=tok",
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "ingest.test"},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- p.Push(ctx, adapter.VideoSource{URL: src.URL, Codec: "mjpeg", Container: adapter.ContainerMJPEG}, dst)
	}()

	waitFor(t, "mjpeg->rtmps frames", func() bool {
		_, _, _, got := srv.snapshot()
		return len(got) >= 10
	})
	cancel()
	<-errCh
}
