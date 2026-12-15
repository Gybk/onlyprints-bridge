package publisher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bluenviron/gortmplib"
	rtmpcodecs "github.com/bluenviron/gortmplib/pkg/codecs"
	"github.com/bluenviron/gortsplib/v5"
	"github.com/bluenviron/gortsplib/v5/pkg/base"
	"github.com/bluenviron/gortsplib/v5/pkg/format"
	"github.com/bluenviron/mediacommon/v2/pkg/codecs/h264"
	"github.com/bluenviron/mediacommon/v2/pkg/formats/fmp4"
	mp4codecs "github.com/bluenviron/mediacommon/v2/pkg/formats/mp4/codecs"
	"github.com/pion/rtp"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const (
	rtmpDialTimeout  = 10 * time.Second
	rtmpWriteTimeout = 10 * time.Second
	maxBoxSize       = 16 << 20
	maxInitSize      = 1 << 20
)

// ErrSource reports a source that does not carry usable H.264.
var ErrSource = errors.New("publisher: unusable video source")

// RTMPPusher streamcopies H.264 from RTSP(S) or fMP4-over-HTTP into an RTMPS publisher,
// and transcodes HTTP MJPEG streams to H.264 via a local ffmpeg binary.
type RTMPPusher struct {
	HTTPClient *http.Client
	FFmpegPath func(context.Context) (string, error)
}

// Push implements MediaPusher.
func (p *RTMPPusher) Push(ctx context.Context, src adapter.VideoSource, dst Target) (err error) {
	sink, err := newRTMPSink(ctx, dst)
	if err != nil {
		return err
	}
	defer sink.close()
	defer func() { err = sink.redact(err) }()
	switch src.Container {
	case adapter.ContainerRTSP:
		return pushRTSP(ctx, src, sink)
	case adapter.ContainerFMP4:
		hc := p.HTTPClient
		if hc == nil {
			// Local go2rtc only: LAN-only dialing, no proxy, no redirects.
			hc = lan.StreamHTTPClient()
		}
		return pushFMP4(ctx, hc, src, sink)
	case adapter.ContainerMJPEG:
		return p.pushMJPEG(ctx, src, sink)
	default:
		return fmt.Errorf("%w: container %q", ErrSource, src.Container)
	}
}

// rtmpSink opens the RTMPS publication lazily, once SPS/PPS and a random access unit are known.
type rtmpSink struct {
	ctx   context.Context
	dst   Target
	url   *url.URL
	token string
	// stopClose unregisters the context.AfterFunc that closes the socket on cancel.
	stopClose func() bool

	mu     sync.Mutex
	client *gortmplib.Client
	writer *gortmplib.Writer
	track  *gortmplib.Track
	sps    []byte
	pps    []byte
	base   time.Duration
	closed bool
}

func newRTMPSink(ctx context.Context, dst Target) (*rtmpSink, error) {
	u, err := url.Parse(dst.URL)
	if err != nil || u.Scheme != "rtmps" || u.Host == "" || dst.TLSConfig == nil {
		return nil, errors.New("publisher: ingest target must be rtmps with TLS config")
	}
	return &rtmpSink{ctx: ctx, dst: dst, url: u, token: u.Query().Get("token")}, nil
}

// redact strips the single-use ingest token from errors before they reach logs.
func (s *rtmpSink) redact(err error) error {
	if err == nil || s.token == "" || !strings.Contains(err.Error(), s.token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), s.token, "REDACTED"))
}

// open dials RTMPS under the publication context: cancellation (stop command or
// lease watchdog) aborts the dial/handshake and later closes the socket directly,
// without waiting for the write mutex.
func (s *rtmpSink) open() error {
	ctx, cancel := context.WithTimeout(s.ctx, rtmpDialTimeout)
	defer cancel()
	tlsDialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: s.dst.TLSConfig}
	c := &gortmplib.Client{URL: s.url, Publish: true, TLSConfig: s.dst.TLSConfig,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := tlsDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if v := conn.(*tls.Conn).ConnectionState().Version; v != tls.VersionTLS13 {
				conn.Close()
				return nil, fmt.Errorf("publisher: ingest negotiated TLS %x, want 1.3", v)
			}
			return conn, nil
		}}
	// Initialize closes the socket itself if ctx ends during the RTMP handshake.
	if err := c.Initialize(ctx); err != nil {
		return fmt.Errorf("rtmps publish: %w", err)
	}
	nc := c.NetConn()
	s.stopClose = context.AfterFunc(s.ctx, func() { nc.Close() })
	track := &gortmplib.Track{Codec: &rtmpcodecs.H264{SPS: s.sps, PPS: s.pps}}
	w := &gortmplib.Writer{Conn: c, Tracks: []*gortmplib.Track{track}}
	_ = c.NetConn().SetWriteDeadline(time.Now().Add(rtmpWriteTimeout))
	if err := w.Initialize(); err != nil {
		c.Close()
		return fmt.Errorf("rtmps tracks: %w", err)
	}
	s.client, s.writer, s.track = c, w, track
	return nil
}

func (s *rtmpSink) write(pts, dts time.Duration, au [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	for _, n := range au {
		if len(n) == 0 {
			continue
		}
		switch h264.NALUType(n[0] & 0x1f) {
		case h264.NALUTypeSPS:
			s.sps = n
		case h264.NALUTypePPS:
			s.pps = n
		}
	}
	if s.writer == nil {
		if s.sps == nil || s.pps == nil || !h264.IsRandomAccess(au) {
			return nil
		}
		if err := s.open(); err != nil {
			return err
		}
		s.base = dts
	}
	deadline := time.Now().Add(rtmpWriteTimeout)
	if d, ok := s.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = s.client.NetConn().SetWriteDeadline(deadline)
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return s.writer.WriteH264(s.track, pts-s.base, dts-s.base, au)
}

func (s *rtmpSink) setParams(sps, pps []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sps != nil {
		s.sps = sps
	}
	if pps != nil {
		s.pps = pps
	}
}

func (s *rtmpSink) close() {
	if s.stopClose != nil {
		s.stopClose()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

func ticksToDuration(v int64, clock int64) time.Duration {
	return time.Duration(v/clock)*time.Second + time.Duration(v%clock)*time.Second/time.Duration(clock)
}

func rtspAddr(u *base.URL) string {
	port := u.Port()
	if port == "" {
		port = "554"
		if u.Scheme == "rtsps" {
			port = "322"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// singleOriginDial allows exactly one LAN connection to the source's own address:
// gortsplib follows DESCRIBE 3xx redirects (forwarding credentials) by redialing,
// so any second dial or a different address is refused.
func singleOriginDial(addr string) func(context.Context, string, string) (net.Conn, error) {
	var used atomic.Bool
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != addr || used.Swap(true) {
			return nil, fmt.Errorf("%w: rtsp redirect or second connection refused", ErrSource)
		}
		return lan.Dialer().DialContext(ctx, network, address)
	}
}

func pushRTSP(ctx context.Context, src adapter.VideoSource, sink *rtmpSink) error {
	u, err := base.ParseURL(src.URL)
	if err != nil {
		return fmt.Errorf("%w: bad rtsp url", ErrSource)
	}
	proto := gortsplib.ProtocolTCP
	// The camera is a LAN source: refuse public and cloud-metadata peers after DNS
	// resolution, and pin the single TCP connection to the configured host:port.
	c := &gortsplib.Client{Scheme: u.Scheme, Host: u.Host, TLSConfig: src.TLSConfig, Protocol: &proto, DialContext: singleOriginDial(rtspAddr(u))}
	if err := c.Start(); err != nil {
		return err
	}
	var closeOnce sync.Once
	closeClient := func() { closeOnce.Do(c.Close) }
	defer closeClient()

	desc, _, err := c.Describe(u)
	if err != nil {
		return err
	}
	var forma *format.H264
	medi := desc.FindFormat(&forma)
	if medi == nil {
		return fmt.Errorf("%w: no H.264 track", ErrSource)
	}
	dec, err := forma.CreateDecoder()
	if err != nil {
		return err
	}
	sink.setParams(forma.SafeParams())
	if _, err := c.Setup(desc.BaseURL, medi, 0, 0); err != nil {
		return err
	}

	errCh := make(chan error, 2)
	clock := int64(forma.ClockRate())
	sdpSPS, sdpPPS := forma.SafeParams()
	feed := &rtspFeed{sps: sdpSPS, pps: sdpPPS, clock: clock, sink: sink}
	c.OnPacketRTP(medi, forma, func(pkt *rtp.Packet) {
		pts, ok := c.PacketPTS(medi, pkt)
		if !ok {
			return
		}
		au, err := dec.Decode(pkt)
		if err != nil {
			return
		}
		if err := feed.handle(pts, au); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	})
	if _, err := c.Play(nil); err != nil {
		return err
	}
	go func() { errCh <- c.Wait() }()
	select {
	case <-ctx.Done():
		closeClient()
		return ctx.Err()
	case err := <-errCh:
		closeClient()
		if err == nil {
			err = io.EOF
		}
		return err
	}
}

// rtspFeed turns depacketized RTP access units into timestamped AUs. Cameras that
// send SPS/PPS only out-of-band (SDP sprop-parameter-sets) get them prepended to
// every IDR so the DTS extractor and the RTMP sink never drop random access units.
type rtspFeed struct {
	sps, pps []byte
	clock    int64
	dtsEx    *h264.DTSExtractor
	sink     auSink
}

type auSink interface {
	write(pts, dts time.Duration, au [][]byte) error
}

func (f *rtspFeed) handle(pts int64, au [][]byte) error {
	hasSPS, hasPPS := false, false
	for _, n := range au {
		if len(n) == 0 {
			continue
		}
		switch h264.NALUType(n[0] & 0x1f) {
		case h264.NALUTypeSPS:
			hasSPS, f.sps = true, n
		case h264.NALUTypePPS:
			hasPPS, f.pps = true, n
		}
	}
	if h264.IsRandomAccess(au) && f.sps != nil && f.pps != nil && (!hasSPS || !hasPPS) {
		withParams := make([][]byte, 0, len(au)+2)
		if !hasSPS {
			withParams = append(withParams, f.sps)
		}
		if !hasPPS {
			withParams = append(withParams, f.pps)
		}
		au = append(withParams, au...)
	}
	if f.dtsEx == nil {
		if !h264.IsRandomAccess(au) {
			return nil
		}
		f.dtsEx = h264.NewDTSExtractor()
	}
	dts, err := f.dtsEx.Extract(au, pts)
	if err != nil {
		f.dtsEx = nil
		return nil
	}
	return f.sink.write(ticksToDuration(pts, f.clock), ticksToDuration(dts, f.clock), au)
}

// boxReader reads top-level ISO BMFF boxes from a live fMP4 stream.
type boxReader struct{ r *bufio.Reader }

func (b *boxReader) next() (string, []byte, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(b.r, hdr); err != nil {
		return "", nil, err
	}
	size := uint64(binary.BigEndian.Uint32(hdr[:4]))
	typ := string(hdr[4:8])
	if size == 1 {
		ext := make([]byte, 8)
		if _, err := io.ReadFull(b.r, ext); err != nil {
			return "", nil, err
		}
		size = binary.BigEndian.Uint64(ext)
		hdr = append(hdr, ext...)
	}
	if size < uint64(len(hdr)) || size > maxBoxSize {
		return "", nil, fmt.Errorf("%w: fmp4 box %q size %d", ErrSource, typ, size)
	}
	buf := make([]byte, size)
	copy(buf, hdr)
	if _, err := io.ReadFull(b.r, buf[len(hdr):]); err != nil {
		return "", nil, err
	}
	return typ, buf, nil
}

func pushFMP4(ctx context.Context, hc *http.Client, src adapter.VideoSource, sink *rtmpSink) error {
	u, err := url.Parse(src.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%w: bad fmp4 url", ErrSource)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: fmp4 status %d", ErrSource, resp.StatusCode)
	}
	return consumeFMP4(ctx, resp.Body, sink)
}

func consumeFMP4(ctx context.Context, body io.Reader, sink *rtmpSink) error {
	br := &boxReader{r: bufio.NewReaderSize(body, 64<<10)}
	var initBuf []byte
	var trackID int
	var timescale uint32
	var moof []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		typ, box, err := br.next()
		if err != nil {
			return err
		}
		switch typ {
		case "ftyp":
			initBuf = append(initBuf[:0], box...)
		case "moov":
			if len(initBuf)+len(box) > maxInitSize {
				return fmt.Errorf("%w: fmp4 init too large", ErrSource)
			}
			var ini fmp4.Init
			if err := ini.Unmarshal(bytes.NewReader(append(initBuf, box...))); err != nil {
				return fmt.Errorf("%w: fmp4 init: %v", ErrSource, err)
			}
			trackID = 0
			for _, t := range ini.Tracks {
				if c, ok := t.Codec.(*mp4codecs.H264); ok {
					trackID, timescale = t.ID, t.TimeScale
					sink.setParams(c.SPS, c.PPS)
					break
				}
			}
			if trackID == 0 || timescale == 0 {
				return fmt.Errorf("%w: no H.264 track", ErrSource)
			}
		case "moof":
			moof = box
		case "mdat":
			if moof == nil || trackID == 0 {
				continue
			}
			var parts fmp4.Parts
			err := parts.Unmarshal(append(moof, box...))
			moof = nil
			if err != nil {
				return fmt.Errorf("%w: fmp4 part: %v", ErrSource, err)
			}
			if err := writeParts(parts, trackID, int64(timescale), sink); err != nil {
				return err
			}
		}
	}
}

func writeParts(parts fmp4.Parts, trackID int, clock int64, sink *rtmpSink) error {
	for _, part := range parts {
		for _, pt := range part.Tracks {
			if pt.ID != trackID {
				continue
			}
			dts := int64(pt.BaseTime)
			for _, smp := range pt.Samples {
				au, err := smp.GetH264()
				if err == nil && len(au) > 0 {
					pts := dts + int64(smp.PTSOffset)
					if err := sink.write(ticksToDuration(pts, clock), ticksToDuration(dts, clock), au); err != nil {
						return err
					}
				}
				dts += int64(smp.Duration)
			}
		}
	}
	return nil
}
