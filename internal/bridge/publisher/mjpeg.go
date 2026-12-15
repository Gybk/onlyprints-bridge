package publisher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os/exec"
	"strings"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const (
	maxMJPEGFrameBytes = 8 << 20
	maxFFmpegStderr    = 4096
)

var jpegSOI = []byte{0xff, 0xd8}

func (p *RTMPPusher) pushMJPEG(ctx context.Context, src adapter.VideoSource, sink *rtmpSink) error {
	lookup := p.FFmpegPath
	if lookup == nil {
		lookup = func(context.Context) (string, error) {
			return exec.LookPath("ffmpeg")
		}
	}
	ffmpegBin, err := lookup(ctx)
	if err != nil {
		return fmt.Errorf("%w: ffmpeg unavailable: %v", ErrSource, err)
	}

	hc := p.HTTPClient
	if hc == nil {
		hc = lan.StreamHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	var closeBodyOnce sync.Once
	closeBody := func() { closeBodyOnce.Do(func() { _ = resp.Body.Close() }) }
	defer closeBody()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: mjpeg status %d", ErrSource, resp.StatusCode)
	}

	stopWatch := context.AfterFunc(ctx, closeBody)
	defer stopWatch()

	// ffmpeg never receives camera URLs, credentials or ingest tokens: only pipe:0/pipe:1.
	cmd := exec.CommandContext(ctx, ffmpegBin,
		"-hide_banner", "-loglevel", "error",
		"-f", "mjpeg", "-use_wallclock_as_timestamps", "1", "-i", "pipe:0",
		"-an",
		"-vf", "scale='min(1280,iw)':-2,format=yuv420p",
		"-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
		"-profile:v", "baseline", "-level", "3.1", "-bf", "0",
		"-g", "30", "-keyint_min", "15",
		"-b:v", "1500k", "-maxrate", "2000k", "-bufsize", "3000k",
		"-f", "mp4", "-movflags", "frag_keyframe+empty_moov+default_base_moof+omit_tfhd_offset",
		"pipe:1",
	)
	hideWindow(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderrBuf limitedBuffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start ffmpeg: %v", ErrSource, err)
	}

	feedErrCh := make(chan error, 1)
	go func() {
		ferr := copyMJPEGFrames(ctx, resp.Header.Get("Content-Type"), resp.Body, stdin)
		_ = stdin.Close()
		feedErrCh <- ferr
	}()

	muxErr := consumeFMP4(ctx, stdout, sink)
	closeBody()
	waitErr := cmd.Wait()
	feedErr := <-feedErrCh

	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if muxErr != nil && !errors.Is(muxErr, io.EOF) {
		return muxErr
	}
	if waitErr != nil {
		if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
			return fmt.Errorf("%w: ffmpeg: %s", ErrSource, msg)
		}
		return fmt.Errorf("%w: ffmpeg exit: %v", ErrSource, waitErr)
	}
	if feedErr != nil && !errors.Is(feedErr, io.EOF) {
		return feedErr
	}
	return io.EOF
}

func copyMJPEGFrames(ctx context.Context, contentType string, body io.Reader, dst io.Writer) error {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return fmt.Errorf("%w: invalid mjpeg content-type", ErrSource)
	}
	if strings.EqualFold(mediaType, "image/jpeg") {
		frame, err := io.ReadAll(io.LimitReader(body, maxMJPEGFrameBytes+1))
		if err != nil {
			return err
		}
		if len(frame) > maxMJPEGFrameBytes || !bytes.HasPrefix(frame, jpegSOI) {
			return fmt.Errorf("%w: invalid jpeg frame", ErrSource)
		}
		_, err = dst.Write(frame)
		return err
	}
	if !strings.EqualFold(mediaType, "multipart/x-mixed-replace") {
		return fmt.Errorf("%w: unsupported mjpeg media type %q", ErrSource, mediaType)
	}
	boundary := strings.TrimPrefix(strings.TrimSpace(params["boundary"]), "--")
	if boundary == "" {
		return fmt.Errorf("%w: missing mjpeg boundary", ErrSource)
	}
	mr := multipart.NewReader(body, boundary)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		part, err := mr.NextPart()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		frame, rerr := io.ReadAll(io.LimitReader(part, maxMJPEGFrameBytes+1))
		_ = part.Close()
		if rerr != nil {
			return rerr
		}
		if len(frame) > maxMJPEGFrameBytes {
			return fmt.Errorf("%w: mjpeg frame exceeds %d bytes", ErrSource, maxMJPEGFrameBytes)
		}
		if len(frame) == 0 {
			continue
		}
		if !bytes.HasPrefix(frame, jpegSOI) {
			continue
		}
		if _, werr := dst.Write(frame); werr != nil {
			return werr
		}
	}
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := maxFFmpegStderr - b.buf.Len()
	if rem > 0 {
		chunk := p
		if len(chunk) > rem {
			chunk = chunk[:rem]
		}
		_, _ = b.buf.Write(chunk)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
