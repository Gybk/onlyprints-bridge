package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/publisher"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type fakeSession struct {
	cmds       chan bridgev1.CommandMessage
	done       chan struct{}
	heartbeats atomic.Int32
	closed     atomic.Bool
}

func (s *fakeSession) Commands() <-chan bridgev1.CommandMessage { return s.cmds }
func (s *fakeSession) Done() <-chan struct{}                    { return s.done }
func (s *fakeSession) Heartbeat(context.Context) (time.Time, error) {
	s.heartbeats.Add(1)
	return time.Now(), nil
}
func (s *fakeSession) ServerNow() time.Time { return time.Now().UTC() }
func (s *fakeSession) Close() error         { s.closed.Store(true); return nil }

type recordingPusher struct {
	mu     sync.Mutex
	pushes int
}

func (p *recordingPusher) Push(ctx context.Context, _ adapter.VideoSource, _ publisher.Target) error {
	p.mu.Lock()
	p.pushes++
	p.mu.Unlock()
	<-ctx.Done()
	return ctx.Err()
}

type bridgeFixture struct {
	dir             string
	env             map[string]string
	cmdSK           ed25519.PrivateKey
	kid             string
	device, channel uuid.UUID
	cfg             config.BridgeConfig
}

func newBridgeFixture(t *testing.T) *bridgeFixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	f := &bridgeFixture{dir: dir, env: map[string]string{}, device: uuid.New(), channel: uuid.New()}
	f.cfg = config.BridgeConfig{ServerURL: "wss://bridge.example.test/ws/bridge/v1", StateDir: dir, ShutdownTimeout: time.Second}
	return f
}

func (f *bridgeFixture) getenv(k string) string { return f.env[k] }

func (f *bridgeFixture) pair(t *testing.T) {
	t.Helper()
	rootPK, rootSK, _ := ed25519.GenerateKey(rand.Reader)
	cmdPK, cmdSK, _ := ed25519.GenerateKey(rand.Reader)
	authPK, _, _ := ed25519.GenerateKey(rand.Reader)
	ks, err := crypto.SignKeyset(rootSK, crypto.ServerKeyset{Version: 1, IssuedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour),
		CmdSigningKeys: map[string][]byte{crypto.KeyID(cmdPK): cmdPK}, BridgeAuthKeys: map[string][]byte{crypto.KeyID(authPK): authPK}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.LoadOrCreate(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.SaveBinding(f.device, f.channel, ks); err != nil {
		t.Fatal(err)
	}
	f.cmdSK, f.kid = cmdSK, crypto.KeyID(cmdPK)
	raw, _ := json.Marshal([]ed25519.PublicKey{rootPK})
	f.write(t, "roots.json", raw, 0o600)
	f.env["OP_BRIDGE_ROOT_PKS_FILE"] = filepath.Join(f.dir, "roots.json")
}

func (f *bridgeFixture) write(t *testing.T, name string, data []byte, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func (f *bridgeFixture) adapters(t *testing.T, lc localConfig, mode os.FileMode) {
	t.Helper()
	raw, _ := json.Marshal(lc)
	f.write(t, "adapters.json", raw, mode)
}

func (f *bridgeFixture) start(t *testing.T, ref string) *crypto.SignedEnvelope {
	t.Helper()
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	now := time.Now().UTC()
	env, err := crypto.SignEnvelope(f.cmdSK, crypto.DSTCommand, f.kid, bridgev1.StreamStartPayload{
		V: 1, Action: bridgev1.ActionStreamStart, CommandID: uuid.New(), DeviceID: f.device, ChannelID: f.channel,
		StreamID: uuid.New(), PrinterRef: ref, Generation: 1, MediaPath: "p/0123456789abcdef0123456789abcdef",
		IngestEndpoint: "rtmps://ingest.example.test:1936", IngestToken: base64.RawURLEncoding.EncodeToString(tok),
		IssuedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(20 * time.Second).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func withPusher(t *testing.T, app *bridgeApp, p publisher.MediaPusher) {
	t.Helper()
	ctl, err := publisher.New(publisher.Options{Adapters: app.adapters, Pusher: p, Verifier: app.verifier, Policy: app.policy})
	if err != nil {
		t.Fatal(err)
	}
	app.ctl = ctl
	t.Cleanup(ctl.Stop)
}

// [B1] build/initialization of the Bridge run loop fails closed on every missing input.
func TestBuildBridgeFailsClosed(t *testing.T) {
	f := newBridgeFixture(t)
	if _, err := buildBridge(f.cfg, f.getenv, nil); !errors.Is(err, ErrNotPaired) {
		t.Fatalf("unpaired bridge: %v", err)
	}
	f.pair(t)
	if _, err := buildBridge(f.cfg, func(string) string { return "" }, nil); err == nil {
		t.Fatal("started without platform root keys")
	}
	if _, err := buildBridge(f.cfg, f.getenv, nil); err == nil {
		t.Fatal("started without adapters file")
	}
	f.adapters(t, localConfig{Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}}}, 0o644)
	if _, err := buildBridge(f.cfg, f.getenv, nil); err == nil {
		t.Fatal("world-readable adapters file (camera credentials) accepted")
	}
	for name, lc := range map[string]localConfig{
		"unknown type":   {Printers: []printerSpec{{Type: "telnet", LocalRef: "x"}}},
		"bad policy":     {RemoteStart: "sometimes", Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}}},
		"no printers":    {},
		"duplicate ref":  {Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}, {Type: "fake", LocalRef: "sim"}}},
		"plain rtsp url": {Printers: []printerSpec{{Type: "rtspgeneric", LocalRef: "cam", Vendor: "bambu", RTSPURL: "http://192.0.2.10/x"}}},
	} {
		f.adapters(t, lc, 0o600)
		if _, err := buildBridge(f.cfg, f.getenv, nil); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	f.adapters(t, localConfig{Printers: []printerSpec{
		{Type: "fake", LocalRef: "sim"},
		{Type: "go2rtc", LocalRef: "h2s", Vendor: "bambu", Model: "H2S", Source: "h2s"},
		{Type: "rtspgeneric", LocalRef: "cam", Vendor: "bambu", Model: "H2S", RTSPURL: "rtsps://192.168.0.10:322/streaming/live/1"},
	}}, 0o600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(app.adapters) != 3 || app.policy == nil {
		t.Fatal("adapters or default while_printing policy wrong")
	}
	if _, ok := app.key(f.kid); !ok {
		t.Fatal("certified command key not derived from the pinned keyset")
	}
}

// [B1] a session delivers verified commands to the publisher and heartbeats renew the lease.
func TestBridgeSessionLoop(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.adapters(t, localConfig{RemoteStart: policyRemoteAlways, Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}}}, 0o600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	pusher := &recordingPusher{}
	withPusher(t, app, pusher)
	s := &fakeSession{cmds: make(chan bridgev1.CommandMessage, 4), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dials := atomic.Int32{}
	go app.run(ctx, func(context.Context) (session, error) {
		if dials.Add(1) == 1 {
			return s, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	s.cmds <- bridgev1.CommandMessage{Type: bridgev1.TypeCommand, Envelope: f.start(t, "sim")}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, ok := app.ctl.Active(); ok && s.heartbeats.Load() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("verified stream.start not applied or no heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(s.done)
	for !s.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("ended session not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// [B1] remote_start: while_printing rejects starts when the print status is unknown.
func TestWhilePrintingPolicyFailsClosed(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.adapters(t, localConfig{RemoteStart: "while_printing", Printers: []printerSpec{
		{Type: "fake", LocalRef: "sim"},
		{Type: "go2rtc", LocalRef: "h2s", Vendor: "bambu", Model: "H2S", Source: "h2s"},
	}}, 0o600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	withPusher(t, app, &recordingPusher{})
	if err := app.ctl.HandleCommand(f.start(t, "h2s")); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("unknown print status must deny remote start, got %v", err)
	}
	if _, _, ok := app.ctl.Active(); ok {
		t.Fatal("publication started despite policy")
	}
	if err := app.ctl.HandleCommand(f.start(t, "sim")); err != nil {
		t.Fatalf("printing printer denied: %v", err)
	}
	if _, _, ok := app.ctl.Active(); !ok {
		t.Fatal("allowed start not active")
	}
}

func TestSessionCloseCancelsPolicyAndDropsQueue(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.adapters(t, localConfig{RemoteStart: policyWhilePrinting, Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}}}, 0600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	app.policy = func(ctx context.Context, _ adapter.PrinterAdapter, _ *bridgev1.StreamStartPayload) error {
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-ctx.Done():
			case <-release:
			}
		}
		return nil
	}
	withPusher(t, app, &recordingPusher{})
	s := &fakeSession{cmds: make(chan bridgev1.CommandMessage, 2), done: make(chan struct{})}
	for range 2 {
		s.cmds <- bridgev1.CommandMessage{Envelope: f.start(t, "sim")}
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); app.serveSession(t.Context(), s) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("command not received")
	}
	close(s.done)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("policy still running after close")
	}
	if _, _, active := app.ctl.Active(); active || calls.Load() != 1 {
		t.Fatal("command from closed session applied")
	}
}

type silentAdapter struct {
	adapter.PrinterAdapter
	sample *bridgev1.TelemetryV1
	err    error
}

func (s silentAdapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return s.sample, s.err
}

func TestWhilePrintingStopsDespiteHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sample *bridgev1.TelemetryV1
		err    error
	}{
		{"unknown", &bridgev1.TelemetryV1{Online: true, Status: "unknown"}, nil},
		{"expired MQTT", &bridgev1.TelemetryV1{Online: false, Status: "unknown"}, nil},
		{"offline", &bridgev1.TelemetryV1{Status: "printing"}, nil},
		{"error", nil, errors.New("no report")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBridgeFixture(t)
			f.pair(t)
			f.adapters(t, localConfig{RemoteStart: policyWhilePrinting, Printers: []printerSpec{{Type: "fake", LocalRef: "sim"}}}, 0600)
			app, err := buildBridge(f.cfg, f.getenv, nil)
			if err != nil {
				t.Fatal(err)
			}
			live := app.adapters[0]
			ad := silentAdapter{live, tc.sample, tc.err}
			app.adapters = []adapter.PrinterAdapter{ad}
			withPusher(t, app, &recordingPusher{})
			if err = app.ctl.HandleCommand(f.start(t, "sim")); !errors.Is(err, ErrPolicyDenied) {
				t.Fatalf("stale start: %v", err)
			}
			app.adapters = []adapter.PrinterAdapter{live}
			withPusher(t, app, &recordingPusher{})
			if err = app.ctl.HandleCommand(f.start(t, "sim")); err != nil {
				t.Fatal(err)
			}
			s := &fakeSession{}
			at := time.Now()
			for _, offset := range []time.Duration{0, 61 * time.Second} {
				if _, err := s.Heartbeat(t.Context()); err != nil {
					t.Fatal(err)
				}
				app.ctl.RenewLease()
				app.pollOnce(t.Context(), s, ad, func() time.Time { return at.Add(offset) })
				if _, _, active := app.ctl.Active(); active != (offset == 0) {
					t.Fatalf("active=%v at %v", active, offset)
				}
			}
		})
	}
}

func TestMoonrakerWithMJPEGCamera(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.adapters(t, localConfig{
		RemoteStart: policyWhilePrinting,
		Printers: []printerSpec{
			{
				Type:          "moonraker",
				LocalRef:      "creality-1",
				Model:         "K1",
				BaseURL:       "http://192.168.1.50:7125",
				VideoMJPEGURL: "http://cam:secret99@192.168.1.50:8080/?action=stream",
			},
			{
				Type:          "mjpeg",
				LocalRef:      "cam-only",
				Model:         "Bench Cam",
				VideoMJPEGURL: "http://192.168.1.51:8080/?action=stream",
			},
		},
	}, 0o600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatalf("buildBridge with mjpeg failed: %v", err)
	}
	defer closeAdapters(app.adapters)

	infos := printerInfos(app.adapters, app.specs)
	if len(infos) != 2 {
		t.Fatalf("expected 2 printer infos, got %d", len(infos))
	}
	src, err := app.adapters[0].VideoSource(context.Background())
	if err != nil || src.Container != adapter.ContainerMJPEG {
		t.Fatalf("expected MJPEG video source, got %+v err=%v", src, err)
	}
}
