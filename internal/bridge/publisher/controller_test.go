package publisher

import (
	"context"
	"crypto/tls"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/fake"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakePusher struct {
	mu      sync.Mutex
	targets []Target
	running int
	fail    error
	started chan struct{}
}

func (p *fakePusher) Push(ctx context.Context, _ adapter.VideoSource, dst Target) error {
	p.mu.Lock()
	p.targets = append(p.targets, dst)
	fail := p.fail
	if fail == nil {
		p.running++
	}
	p.mu.Unlock()
	select {
	case p.started <- struct{}{}:
	default:
	}
	if fail != nil {
		return fail
	}
	<-ctx.Done()
	p.mu.Lock()
	p.running--
	p.mu.Unlock()
	return ctx.Err()
}

func (p *fakePusher) state() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.targets), p.running
}

type ctlFixture struct {
	*cmdFixture
	clock  *testClock
	pusher *fakePusher
	ctl    *Controller
	sleeps []time.Duration
	mu     sync.Mutex
}

func newCtlFixture(t *testing.T, fail error) *ctlFixture {
	t.Helper()
	f := &ctlFixture{cmdFixture: newCmdFixture(t), pusher: &fakePusher{fail: fail, started: make(chan struct{}, 64)}}
	f.clock = &testClock{t: f.now}
	v := f.verifier(memDedup{})
	v.Now = f.clock.Now
	ctl, err := New(Options{
		Adapters: []adapter.PrinterAdapter{fake.New("printer-1")}, Pusher: f.pusher, Verifier: v,
		Now: f.clock.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			f.mu.Lock()
			f.sleeps = append(f.sleeps, d)
			f.mu.Unlock()
			f.clock.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.ctl = ctl
	t.Cleanup(ctl.Stop)
	return f
}

func (f *ctlFixture) send(t *testing.T, v any) error {
	t.Helper()
	return f.ctl.HandleCommand(f.sign(t, f.sk, crypto.DSTCommand, f.kid, v))
}

func (f *ctlFixture) stopCmd(p bridgev1.StreamStartPayload, gen int64) bridgev1.StreamStopPayload {
	now := f.clock.Now()
	return bridgev1.StreamStopPayload{V: 1, Action: bridgev1.ActionStreamStop, CommandID: uuid.New(), DeviceID: f.device,
		ChannelID: f.channel, StreamID: p.StreamID, Generation: gen, Reason: "owner_stop",
		IssuedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(20 * time.Second).UnixMilli()}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestControllerStartBuildsTLSTargetAndStops(t *testing.T) {
	f := newCtlFixture(t, nil)
	p := f.start()
	if err := f.send(t, p); err != nil {
		t.Fatal(err)
	}
	<-f.pusher.started
	f.pusher.mu.Lock()
	dst := f.pusher.targets[0]
	f.pusher.mu.Unlock()
	u, err := url.Parse(dst.URL)
	if err != nil || u.Scheme != "rtmps" || u.Host != "ingest.example.test:1936" || u.Path != "/"+p.MediaPath || u.Query().Get("token") != p.IngestToken {
		t.Fatalf("target url %v %v", u, err)
	}
	if dst.TLSConfig == nil || dst.TLSConfig.MinVersion != tls.VersionTLS13 || dst.TLSConfig.InsecureSkipVerify || dst.TLSConfig.ServerName != "ingest.example.test" {
		t.Fatalf("tls config %+v", dst.TLSConfig)
	}
	if id, gen, ok := f.ctl.Active(); !ok || id != p.StreamID || gen != 1 {
		t.Fatal("not active")
	}
	other := p
	other.StreamID = uuid.New()
	if err := f.send(t, f.stopCmd(other, 2)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := f.ctl.Active(); !ok {
		t.Fatal("stop for another stream must be ignored")
	}
	if err := f.send(t, f.stopCmd(p, 2)); err != nil {
		t.Fatal(err)
	}
	if _, running := f.pusher.state(); running != 0 {
		t.Fatal("pusher still running after stop")
	}
	if _, _, ok := f.ctl.Active(); ok {
		t.Fatal("still active")
	}
}

func TestAutoOffBlocksReissue(t *testing.T) {
	f := newCtlFixture(t, nil)
	p := f.start()
	if err := f.send(t, p); err != nil {
		t.Fatal(err)
	}
	<-f.pusher.started
	f.ctl.StopPublication(p.StreamID, p.Generation)
	p.CommandID = uuid.New()
	p.Generation++
	if err := f.send(t, p); err == nil {
		t.Fatal("automatic reconnect reopened locally stopped stream")
	}
	p.CommandID = uuid.New()
	p.StreamID = uuid.New()
	if err := f.send(t, p); err != nil {
		t.Fatal(err)
	}
}

func TestControllerUnknownPrinter(t *testing.T) {
	f := newCtlFixture(t, nil)
	p := f.start()
	p.PrinterRef = "missing"
	if err := f.send(t, p); !errors.Is(err, ErrNoAdapter) {
		t.Fatalf("err=%v", err)
	}
}

func TestControllerLeaseWatchdog(t *testing.T) {
	f := newCtlFixture(t, nil)
	if err := f.send(t, f.start()); err != nil {
		t.Fatal(err)
	}
	<-f.pusher.started
	f.clock.Advance(10 * time.Second)
	f.ctl.RenewLease()
	f.clock.Advance(10 * time.Second)
	if f.ctl.CheckLease() {
		t.Fatal("renewed lease expired early")
	}
	f.clock.Advance(6 * time.Second)
	if !f.ctl.CheckLease() {
		t.Fatal("lease older than 15s did not stop publication")
	}
	if _, running := f.pusher.state(); running != 0 {
		t.Fatal("pusher still running after lease expiry")
	}
}

func TestControllerRetriesWithJitterUntilTokenWindow(t *testing.T) {
	f := newCtlFixture(t, errors.New("connection refused"))
	if err := f.send(t, f.start()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "publisher to give up", func() bool { _, _, ok := f.ctl.Active(); return !ok })
	f.mu.Lock()
	defer f.mu.Unlock()
	attempts, _ := f.pusher.state()
	if attempts < 2 || attempts != len(f.sleeps)+1 {
		t.Fatalf("attempts=%d sleeps=%d", attempts, len(f.sleeps))
	}
	var total time.Duration
	for i, d := range f.sleeps {
		ceil := min(500*time.Millisecond<<i, 10*time.Second)
		if d < 0 || d >= ceil {
			t.Fatalf("sleep %d = %v outside [0,%v)", i, d, ceil)
		}
		total += d
	}
	if total >= tokenTTL {
		t.Fatalf("retried past single-use token window: %v", total)
	}
}

func TestControllerConfirmationRequiredStopsImmediately(t *testing.T) {
	f := newCtlFixture(t, adapter.ErrConfirmationRequired)
	if err := f.send(t, f.start()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "publisher to stop", func() bool { _, _, ok := f.ctl.Active(); return !ok })
	if attempts, _ := f.pusher.state(); attempts != 1 || len(f.sleeps) != 0 {
		t.Fatalf("attempts=%d sleeps=%d", attempts, len(f.sleeps))
	}
}

func TestBackoffDelayBounds(t *testing.T) {
	b := Backoff{Base: 500 * time.Millisecond, Max: 10 * time.Second}
	seen := map[time.Duration]bool{}
	for attempt := range 40 {
		ceil := 10 * time.Second
		if attempt < 5 {
			ceil = 500 * time.Millisecond << attempt
		}
		for range 50 {
			d := b.Delay(attempt)
			if d < 0 || d >= ceil {
				t.Fatalf("attempt %d delay %v outside [0,%v)", attempt, d, ceil)
			}
			seen[d] = true
		}
	}
	if len(seen) < 100 {
		t.Fatal("delays are not jittered")
	}
}
