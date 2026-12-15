// Package publisher turns verified stream.start/stream.stop commands into an
// H.264 streamcopy from a local adapter to MediaMTX over RTMPS, with
// exponential backoff + full jitter and a local 15 s lease watchdog.
package publisher

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const (
	// DefaultLease stops publishing when the Control Plane is unreachable for this long.
	DefaultLease    = 15 * time.Second
	tokenTTL        = 45 * time.Second
	watchdogTick    = time.Second
	stopWaitTimeout = 10 * time.Second
)

// ErrNoAdapter reports a stream.start for a printer not configured locally.
var ErrNoAdapter = errors.New("publisher: unknown printer_ref")

// StartPolicy is a local owner policy evaluated after signature verification and
// before any media leaves the LAN (e.g. remote_start: while_printing).
type StartPolicy func(ctx context.Context, ad adapter.PrinterAdapter, p *bridgev1.StreamStartPayload) error

// Target is the RTMPS ingest destination; URL carries the single-use token and is never logged.
type Target struct {
	URL       string
	TLSConfig *tls.Config
}

// MediaPusher copies H.264 access units from src to dst until ctx ends or an error occurs.
type MediaPusher interface {
	Push(ctx context.Context, src adapter.VideoSource, dst Target) error
}

// Backoff computes exponential delays with full jitter.
type Backoff struct {
	Base, Max time.Duration
}

// Delay returns a uniformly random duration in [0, min(Max, Base*2^attempt)).
func (b Backoff) Delay(attempt int) time.Duration {
	ceil := b.Max
	if attempt < 30 {
		if d := b.Base << attempt; d > 0 && d < ceil {
			ceil = d
		}
	}
	if ceil <= 0 {
		return 0
	}
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return time.Duration(binary.BigEndian.Uint64(buf[:]) % uint64(ceil))
}

// Options configures a Controller.
type Options struct {
	Adapters  []adapter.PrinterAdapter
	Pusher    MediaPusher
	Verifier  *Verifier
	Lease     time.Duration
	Backoff   Backoff
	IngestTLS *tls.Config
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration) error
	Logger    *slog.Logger
	Policy    StartPolicy
}

type activeRun struct {
	printerRef string
	streamID   uuid.UUID
	generation int64
	cancel     context.CancelFunc
	done       chan struct{}
}

// Controller owns at most one active publication.
type Controller struct {
	adapters map[string]adapter.PrinterAdapter
	pusher   MediaPusher
	verifier *Verifier
	lease    time.Duration
	backoff  Backoff
	tlsBase  *tls.Config
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	log      *slog.Logger
	policy   StartPolicy

	mu             sync.Mutex
	active         *activeRun
	locallyStopped uuid.UUID
	lastLease      time.Time
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// New validates options.
func New(o Options) (*Controller, error) {
	if o.Pusher == nil || o.Verifier == nil {
		return nil, errors.New("publisher: pusher and verifier are required")
	}
	c := &Controller{adapters: map[string]adapter.PrinterAdapter{}, pusher: o.Pusher, verifier: o.Verifier,
		lease: o.Lease, backoff: o.Backoff, tlsBase: o.IngestTLS, now: o.Now, sleep: o.Sleep, log: o.Logger, policy: o.Policy}
	for _, a := range o.Adapters {
		c.adapters[a.LocalRef()] = a
	}
	if c.lease <= 0 || c.lease > DefaultLease {
		c.lease = DefaultLease
	}
	if c.backoff.Base <= 0 || c.backoff.Max <= 0 {
		c.backoff = Backoff{Base: 500 * time.Millisecond, Max: 10 * time.Second}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.sleep == nil {
		c.sleep = sleepCtx
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	return c, nil
}

// RenewLease records proof of a live Control Plane session (e.g. heartbeat_ack).
func (c *Controller) RenewLease() {
	c.mu.Lock()
	c.lastLease = c.now()
	c.mu.Unlock()
}

// Active reports the stream currently being published.
func (c *Controller) Active() (uuid.UUID, int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		return uuid.Nil, 0, false
	}
	return c.active.streamID, c.active.generation, true
}

// HandleCommand verifies a signed envelope and applies it.
func (c *Controller) HandleCommand(env *crypto.SignedEnvelope) error {
	cmd, err := c.verifier.Verify(env)
	if err != nil {
		return err
	}
	return c.ApplyVerified(cmd)
}
func (c *Controller) ApplyVerified(cmd Command) error {
	return c.ApplyVerifiedContext(context.Background(), cmd)
}

// ApplyVerifiedContext scopes command processing to the session. An established
// stream has its own lease that can survive a brief reconnect.
func (c *Controller) ApplyVerifiedContext(ctx context.Context, cmd Command) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cmd.Stop != nil {
		c.stopIf(func(r *activeRun) bool { return r.streamID == cmd.Stop.StreamID && cmd.Stop.Generation >= r.generation })
		return nil
	}
	if cmd.Start == nil {
		return ErrBadPayload
	}
	return c.start(ctx, cmd.Start)
}

func (c *Controller) target(p *bridgev1.StreamStartPayload) (Target, error) {
	u, err := url.Parse(strings.TrimRight(p.IngestEndpoint, "/") + "/" + p.MediaPath)
	if err != nil {
		return Target{}, ErrBadPayload
	}
	u.RawQuery = url.Values{"token": {p.IngestToken}}.Encode()
	cfg := &tls.Config{}
	if c.tlsBase != nil {
		cfg = c.tlsBase.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.ServerName = u.Hostname()
	return Target{URL: u.String(), TLSConfig: cfg}, nil
}

func (c *Controller) start(session context.Context, p *bridgev1.StreamStartPayload) error {
	ad, ok := c.adapters[p.PrinterRef]
	if !ok {
		return ErrNoAdapter
	}
	if c.policy != nil {
		ctx, cancel := context.WithTimeout(session, 5*time.Second)
		err := c.policy(ctx, ad, p)
		if err == nil {
			err = ctx.Err()
		}
		cancel()
		if err != nil {
			return err
		}
	}
	dst, err := c.target(p)
	if err != nil {
		return err
	}
	if err := session.Err(); err != nil {
		return err
	}
	c.stopIf(func(*activeRun) bool { return true })
	ctx, cancel := context.WithCancel(context.Background())
	r := &activeRun{printerRef: p.PrinterRef, streamID: p.StreamID, generation: p.Generation, cancel: cancel, done: make(chan struct{})}
	c.mu.Lock()
	if err := session.Err(); err != nil {
		c.mu.Unlock()
		cancel()
		return err
	}
	if c.locallyStopped == p.StreamID {
		c.mu.Unlock()
		cancel()
		return ErrBadPayload
	}
	c.active = r
	c.lastLease = c.now()
	c.mu.Unlock()
	go c.publish(ctx, r, ad, dst, c.now().Add(tokenTTL))
	return nil
}

// publish retries until the single-use token's window closes; a consumed token
// cannot be reused, so later reconnects need a fresh stream.start from the CP.
func (c *Controller) publish(ctx context.Context, r *activeRun, ad adapter.PrinterAdapter, dst Target, deadline time.Time) {
	defer close(r.done)
	defer c.clear(r)
	for attempt := 0; ; attempt++ {
		src, err := ad.VideoSource(ctx)
		if err == nil {
			err = c.pusher.Push(ctx, src, dst)
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, adapter.ErrConfirmationRequired) {
			c.log.Error("publication stopped: local confirmation required", "stream_id", r.streamID)
			return
		}
		delay := c.backoff.Delay(attempt)
		if !c.now().Add(delay).Before(deadline) {
			c.log.Warn("publication ended; waiting for a new stream.start", "stream_id", r.streamID, "attempts", attempt+1)
			return
		}
		c.log.Warn("publication failed; retrying", "stream_id", r.streamID, "attempt", attempt+1, "delay", delay)
		if c.sleep(ctx, delay) != nil {
			return
		}
	}
}

func (c *Controller) clear(r *activeRun) {
	c.mu.Lock()
	if c.active == r {
		c.active = nil
	}
	c.mu.Unlock()
}

func (c *Controller) stopIf(match func(*activeRun) bool) {
	c.mu.Lock()
	r := c.active
	if r == nil || !match(r) {
		c.mu.Unlock()
		return
	}
	c.active = nil
	c.mu.Unlock()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(stopWaitTimeout):
		c.log.Error("publisher did not stop in time", "stream_id", r.streamID)
	}
}

func (c *Controller) Publication(ref string) (uuid.UUID, int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.printerRef != ref {
		return uuid.Nil, 0, false
	}
	return c.active.streamID, c.active.generation, true
}
func (c *Controller) StopPublication(id uuid.UUID, gen int64) {
	c.stopIf(func(r *activeRun) bool {
		if r.streamID != id || r.generation != gen {
			return false
		}
		c.locallyStopped = id
		return true
	})
}

// Stop ends any active publication.
func (c *Controller) Stop() { c.stopIf(func(*activeRun) bool { return true }) }

// CheckLease stops publishing if the lease has reached or exceeded the configured window.
func (c *Controller) CheckLease() bool {
	c.mu.Lock()
	var expiredRun *activeRun
	if c.active != nil && c.now().Sub(c.lastLease) >= c.lease {
		expiredRun = c.active
	}
	c.mu.Unlock()
	if expiredRun != nil {
		c.log.Warn("control plane lease expired; stopping publication")
		c.stopIf(func(r *activeRun) bool { return r == expiredRun })
		return true
	}
	return false
}

// Run drives the lease watchdog until ctx ends, then stops publishing.
func (c *Controller) Run(ctx context.Context) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	defer c.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.CheckLease()
		}
	}
}
