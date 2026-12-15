// Command bridge runs the OnlyPrints Bridge edge agent next to the printer:
// it keeps the mutual-Ed25519 WSS session to the Control Plane, verifies signed
// stream.start/stream.stop commands and streamcopies H.264 to MediaMTX.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/bambudirect"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/bambuha"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/fake"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/go2rtc"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/hybrid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/mjpeg"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/moonraker"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/octoprint"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/prusalink"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/agent"
	bridgeffmpeg "github.com/onlyprints/onlyprints-bridge/internal/bridge/ffmpeg"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/publisher"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/setupui"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/lifecycle"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/logging"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

var version = "dev"

const (
	heartbeatInterval   = 5 * time.Second
	policyRemoteAlways  = "always"
	policyWhilePrinting = "while_printing"
)

var (
	// ErrNotPaired means the identity has no device/channel binding yet.
	ErrNotPaired = errors.New("bridge: device is not paired")
	// ErrPolicyDenied rejects a remote start the local owner policy does not allow.
	ErrPolicyDenied = errors.New("bridge: remote start denied by local policy")
)

func main() { os.Exit(run()) }

type printerSpec = setupui.PrinterSpec
type localConfig = setupui.LocalConfig

// directTypes read the printer API directly and may take video from a separate local source.
var directTypes = map[string]bool{"bambu_direct": true, "moonraker": true, "prusalink": true, "octoprint": true}

// session is the subset of *agent.Client used by the run loop.
type session interface {
	SendResult(context.Context, *crypto.SignedEnvelope) error
	SendTelemetry(context.Context, *bridgev1.TelemetryV1) error
	SendPrinters(context.Context, []bridgev1.PrinterInfo) error
	Commands() <-chan bridgev1.CommandMessage
	Done() <-chan struct{}
	Heartbeat(ctx context.Context) (time.Time, error)
	ServerNow() time.Time
	Close() error
}

type bridgeApp struct {
	cfg       config.BridgeConfig
	id        *identity.Identity
	roots     []ed25519.PublicKey
	adapters  []adapter.PrinterAdapter
	specs     []printerSpec
	ctl       *publisher.Controller
	verifier  *publisher.Verifier
	policy    publisher.StartPolicy
	minutes   int
	keyExpiry time.Time
	log       *slog.Logger

	mu           sync.Mutex
	keys         map[string]ed25519.PublicKey
	current      session
	autoStream   uuid.UUID
	missingSince time.Time
	autoOff      agent.AutoOff
}

func loadLocalConfig(path string) (*localConfig, error) { return setupui.LoadLocalConfig(path) }

func buildAdapters(specs []printerSpec, stateDir string) ([]adapter.PrinterAdapter, error) {
	var pins *rtspgeneric.FilePinStore
	pinStore := func() (*rtspgeneric.FilePinStore, error) {
		var err error
		if pins == nil {
			pins, err = rtspgeneric.NewFilePinStore(stateDir)
		}
		return pins, err
	}
	seen := map[string]bool{}
	prefixes := map[string]bool{}
	physical := map[string]bool{}
	var out []adapter.PrinterAdapter
	// Errors name the entry index only: a mistyped local_ref may hold a secret.
	fail := func(i int, err error) ([]adapter.PrinterAdapter, error) {
		closeAdapters(out)
		return nil, fmt.Errorf("printers[%d]: %w", i, err)
	}
	haActions, directActions := false, false
	for _, sp := range specs {
		haActions = haActions || (sp.Type == "bambu_ha" && sp.ActionsEnabled)
		directActions = directActions || (sp.Type == "bambu_direct" && sp.ActionsEnabled)
	}
	if haActions && directActions {
		// bambu_ha cannot be matched to a direct printer reliably (camera host may be a proxy),
		// so a mixed config must not give one Bambu two independent blink budgets.
		return nil, errors.New("actions_enabled is set on both bambu_ha and bambu_direct: disable actions_enabled on bambu_ha before migrating to bambu_direct")
	}
	for i, sp := range specs {
		if !bridgev1.ValidRef(sp.LocalRef) || leaksSecret(sp.LocalRef, specSecrets(sp)) {
			return fail(i, errors.New("invalid or sensitive printer reference"))
		}
		if seen[sp.LocalRef] {
			return fail(i, errors.New("duplicate local_ref"))
		}
		seen[sp.LocalRef] = true
		if err := checkFields(sp); err != nil {
			return fail(i, err)
		}
		for _, k := range physicalKeys(sp) {
			if physical[k] {
				return fail(i, errors.New("printer already configured under another local_ref"))
			}
			physical[k] = true
		}
		var a adapter.PrinterAdapter
		var err error
		switch sp.Type {
		case "rtspgeneric", "rtsp_generic", "bambu_ha":
			if sp.Type == "bambu_ha" {
				if sp.Vendor == "" {
					sp.Vendor = "bambu"
				}
				if sp.Model == "" {
					sp.Model = "H2S"
				}
			}
			if _, err = pinStore(); err != nil {
				return nil, err
			}
			if sp.Type == "bambu_ha" && sp.RTSPURL == "" && sp.BaseURL != "" {
				a, err = go2rtc.New(go2rtc.Config{LocalRef: sp.LocalRef, Vendor: sp.Vendor, Model: sp.Model, BaseURL: sp.BaseURL, Source: sp.Source})
			} else {
				a, err = rtspgeneric.New(rtspgeneric.Config{LocalRef: sp.LocalRef, Vendor: sp.Vendor, Model: sp.Model, RTSPURL: sp.RTSPURL, Pins: pins})
			}
			if err == nil && sp.Type == "bambu_ha" {
				if prefixes[sp.EntityPrefix] {
					return fail(i, errors.New("duplicate HA entity prefix"))
				}
				prefixes[sp.EntityPrefix] = true
				var access, ftpsHost string
				if sp.RTSPURL != "" {
					if cameraURL, perr := url.Parse(sp.RTSPURL); perr == nil {
						ftpsHost = cameraURL.Hostname()
						if cameraURL.User != nil {
							access, _ = cameraURL.User.Password()
						}
					}
				}
				if ftpsHost == "" {
					ftpsHost = sp.Host
				}
				a, err = bambuha.New(bambuha.Config{AccessCode: access, FTPSHost: ftpsHost, Pins: pins, Camera: a, LocalRef: sp.LocalRef, HAURL: sp.HAURL, Token: sp.HAToken, Prefix: sp.EntityPrefix, StateDir: stateDir, ShowTaskName: sp.ShowTaskName, ActionsEnabled: sp.ActionsEnabled})
			}
		case "go2rtc":
			a, err = go2rtc.New(go2rtc.Config{LocalRef: sp.LocalRef, Vendor: sp.Vendor, Model: sp.Model, BaseURL: sp.BaseURL, Source: sp.Source})
		case "mjpeg":
			vendor := sp.Vendor
			if vendor == "" {
				vendor = "camera"
			}
			streamURL := sp.VideoMJPEGURL
			if streamURL == "" {
				streamURL = sp.RTSPURL
			}
			a, err = mjpeg.New(mjpeg.Config{LocalRef: sp.LocalRef, Vendor: vendor, Model: sp.Model, StreamURL: streamURL})
		case "bambu_direct":
			if _, err = pinStore(); err != nil {
				return nil, err
			}
			a, err = bambudirect.New(bambudirect.Config{LocalRef: sp.LocalRef, Model: sp.Model, Host: sp.Host, Serial: sp.Serial, AccessCode: sp.AccessCode,
				RTSPURL: sp.RTSPURL, StateDir: stateDir, ShowTaskName: sp.ShowTaskName, ActionsEnabled: sp.ActionsEnabled, Pins: pins})
		case "moonraker", "prusalink", "octoprint":
			rc := lan.RESTConfig{LocalRef: sp.LocalRef, Vendor: sp.Vendor, Model: sp.Model, BaseURL: sp.BaseURL, APIKey: sp.APIKey, ShowTaskName: sp.ShowTaskName}
			switch sp.Type {
			case "moonraker":
				a, err = moonraker.New(rc)
			case "prusalink":
				a, err = prusalink.New(rc)
			default:
				a, err = octoprint.New(rc)
			}
			if err == nil && sp.ActionsEnabled {
				err = errors.New("actions are not supported by this adapter")
			}
		case "fake":
			a = fake.New(sp.LocalRef)
		default:
			err = fmt.Errorf("unknown adapter type %q", sp.Type)
		}
		if err == nil && directTypes[sp.Type] {
			a, err = withVideo(a, sp, pinStore)
		}
		if err != nil {
			return fail(i, err) // a failed adapter has not started any session yet
		}
		out = append(out, a)
	}
	return out, nil
}

// closeAdapters stops adapters holding resources (bambu_direct MQTT sessions, hybrids).
func closeAdapters(ads []adapter.PrinterAdapter) {
	for _, a := range ads {
		if c, ok := a.(io.Closer); ok {
			_ = c.Close()
		}
	}
}

// checkFields rejects fields that do not belong to the adapter type, so a
// misplaced secret or an ignored camera setting never passes silently.
func checkFields(sp printerSpec) error {
	set := map[string]bool{
		"ha_url": sp.HAURL != "", "ha_token": sp.HAToken != "", "entity_prefix": sp.EntityPrefix != "", "source": sp.Source != "",
		"base_url": sp.BaseURL != "", "rtsp_url": sp.RTSPURL != "", "host": sp.Host != "", "serial": sp.Serial != "",
		"access_code": sp.AccessCode != "", "api_key": sp.APIKey != "", "video_rtsp_url": sp.VideoRTSPURL != "",
		"video_mjpeg_url": sp.VideoMJPEGURL != "", "go2rtc_url": sp.Go2RTCURL != "", "go2rtc_source": sp.Go2RTCSource != "",
		"actions_enabled": sp.ActionsEnabled,
	}
	var allowed []string
	switch sp.Type {
	case "bambu_direct":
		allowed = []string{"host", "serial", "access_code", "rtsp_url", "video_rtsp_url", "video_mjpeg_url", "go2rtc_url", "go2rtc_source", "actions_enabled"}
		if sp.Vendor != "" && sp.Vendor != "bambu" {
			return errors.New("bambu_direct vendor must be bambu")
		}
		if sp.RTSPURL != "" && (sp.VideoRTSPURL != "" || sp.VideoMJPEGURL != "" || sp.Go2RTCURL != "" || sp.Go2RTCSource != "") {
			return errors.New("set either rtsp_url or an external camera")
		}
	case "moonraker", "prusalink", "octoprint":
		allowed = []string{"base_url", "api_key", "rtsp_url", "video_rtsp_url", "video_mjpeg_url", "go2rtc_url", "go2rtc_source", "actions_enabled"}
	case "mjpeg":
		allowed = []string{"video_mjpeg_url", "rtsp_url"}
	default:
		// Legacy types keep their lenient decoding; only direct-adapter fields are refused.
		for _, f := range []string{"host", "serial", "access_code", "api_key", "video_rtsp_url", "video_mjpeg_url", "go2rtc_url", "go2rtc_source"} {
			if set[f] {
				return fmt.Errorf("field %s applies only to direct adapters", f)
			}
		}
		return nil
	}
	for f, v := range set {
		if v && !slices.Contains(allowed, f) {
			return fmt.Errorf("field %s is not valid for type %s", f, sp.Type)
		}
	}
	return nil
}

// physicalKeys identifies the physical printer so two local_refs cannot share
// one device (and its blink cooldown/mutex).
func physicalKeys(sp printerSpec) []string {
	var keys []string
	switch sp.Type {
	case "bambu_direct":
		if sp.Serial != "" {
			keys = append(keys, "bambu-serial:"+strings.ToUpper(sp.Serial))
		}
		if host, _, err := lan.ParseHost(sp.Host, "8883"); err == nil {
			keys = append(keys, "bambu-host:"+host)
		}
	case "bambu_ha":
		if u, err := url.Parse(sp.RTSPURL); err == nil && u.Hostname() != "" {
			keys = append(keys, "bambu-host:"+strings.ToLower(u.Hostname()))
		}
	case "moonraker", "prusalink", "octoprint":
		if base, err := lan.ParseBaseURL(sp.BaseURL); err == nil {
			if u, err := url.Parse(base); err == nil {
				port := u.Port()
				if port == "" {
					port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
				}
				keys = append(keys, "rest:"+net.JoinHostPort(u.Hostname(), port))
			}
		}
	}
	return keys
}

// withVideo pairs a direct telemetry adapter with a separate local camera
// (video_rtsp_url, video_mjpeg_url, rtsp_url of REST adapters, or go2rtc_url + go2rtc_source).
func withVideo(a adapter.PrinterAdapter, sp printerSpec, pinStore func() (*rtspgeneric.FilePinStore, error)) (adapter.PrinterAdapter, error) {
	video := sp.VideoRTSPURL
	if sp.Type != "bambu_direct" && sp.RTSPURL != "" {
		if video != "" {
			return nil, errors.New("set either rtsp_url or video_rtsp_url")
		}
		video = sp.RTSPURL
	}
	mjpegURL := sp.VideoMJPEGURL
	var cam adapter.PrinterAdapter
	var err error
	switch {
	case (video != "" || mjpegURL != "") && (sp.Go2RTCSource != "" || sp.Go2RTCURL != ""):
		return nil, errors.New("set either an external camera or go2rtc, not both")
	case video != "" && mjpegURL != "":
		return nil, errors.New("set either video_rtsp_url or video_mjpeg_url, not both")
	case video != "":
		pins, perr := pinStore()
		if perr != nil {
			return nil, perr
		}
		cam, err = rtspgeneric.New(rtspgeneric.Config{LocalRef: a.LocalRef(), Vendor: a.Vendor(), Model: a.Model(), RTSPURL: video, Pins: pins})
	case mjpegURL != "":
		cam, err = mjpeg.New(mjpeg.Config{LocalRef: a.LocalRef(), Vendor: a.Vendor(), Model: a.Model(), StreamURL: mjpegURL})
	case sp.Go2RTCSource != "":
		cam, err = go2rtc.New(go2rtc.Config{LocalRef: a.LocalRef(), Vendor: a.Vendor(), Model: a.Model(), BaseURL: sp.Go2RTCURL, Source: sp.Go2RTCSource})
	case sp.Go2RTCURL != "":
		return nil, errors.New("go2rtc_url requires go2rtc_source")
	default:
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	return hybrid.New(a, cam)
}

// capabilityNames maps adapter capabilities onto the public printer whitelist.
var capabilityNames = map[string]string{"video_h264": "camera", "telemetry": "telemetry", "chamber_light": "blink"}

// specSecrets lists the local credentials of a printer entry: they must never
// appear in anything the Bridge sends to the Control Plane.
func specSecrets(sp printerSpec) []string {
	out := []string{sp.AccessCode, sp.APIKey, sp.HAToken, sp.Serial}
	for _, raw := range []string{sp.RTSPURL, sp.VideoRTSPURL, sp.VideoMJPEGURL, sp.BaseURL, sp.HAURL, sp.Go2RTCURL} {
		if u, err := url.Parse(raw); err == nil && u.User != nil {
			pass, _ := u.User.Password()
			out = append(out, pass)
		}
	}
	return slices.DeleteFunc(out, func(s string) bool { return strings.TrimSpace(s) == "" })
}

// minContainedSecret is the shortest secret checked by substring; shorter ones
// only match exactly so a one-letter password cannot reject every reference.
const minContainedSecret = 4

func leaksSecret(s string, secrets []string) bool {
	for _, secret := range secrets {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(secret)) ||
			len([]rune(strings.TrimSpace(secret))) >= minContainedSecret && lan.ContainsSecret(s, secret) {
			return true
		}
	}
	return false
}

// printerInfos describes the configured printers for the Control Plane using
// only the egress whitelist: no host, serial, access code, API key, URL or
// any local secret of the entry (also when it was typed into the model).
func printerInfos(ads []adapter.PrinterAdapter, specs []printerSpec) []bridgev1.PrinterInfo {
	out := make([]bridgev1.PrinterInfo, 0, min(len(ads), bridgev1.MaxPrinters))
	for i, a := range ads {
		if len(out) == bridgev1.MaxPrinters || i >= len(specs) {
			break
		}
		sp := specs[i]
		secrets := specSecrets(sp)
		typ := sp.Type
		if typ == "rtsp_generic" || typ == "mjpeg" {
			typ = "rtspgeneric"
		}
		p := bridgev1.PrinterInfo{LocalRef: a.LocalRef(), Vendor: a.Vendor(), Model: lan.Redact(a.Model(), secrets...), AdapterType: typ, Capabilities: []string{}}
		for _, c := range a.Capabilities() {
			if name, ok := capabilityNames[c]; ok {
				p.Capabilities = append(p.Capabilities, name)
			}
		}
		if _, err := bridgev1.ValidatePrinters([]bridgev1.PrinterInfo{p}); err != nil || leaksSecret(p.Vendor, secrets) {
			p.Vendor = "generic" // e.g. a camera adapter without a configured vendor
		}
		clean, err := bridgev1.ValidatePrinters([]bridgev1.PrinterInfo{p})
		if err != nil || leaksSecret(clean[0].LocalRef, secrets) {
			continue
		}
		if leaksSecret(clean[0].Model, secrets) || leaksSecret(clean[0].Name, secrets) {
			clean[0].Model, clean[0].Name = "", clean[0].LocalRef
		}
		out = append(out, clean[0])
	}
	return out
}

// whilePrintingPolicy allows a remote start only while the printer reports an
// active print; unknown or unsupported telemetry fails closed.
func whilePrintingPolicy(ctx context.Context, ad adapter.PrinterAdapter, _ *bridgev1.StreamStartPayload) error {
	t, err := ad.Telemetry(ctx)
	if err != nil || t == nil || !t.Online || !agent.Active(t.Status) {
		return ErrPolicyDenied
	}
	return nil
}

// buildBridge loads identity, trust roots, local printers and the publisher.
func buildBridge(cfg config.BridgeConfig, getenv func(string) string, logger *slog.Logger) (*bridgeApp, error) {
	if logger == nil {
		logger = slog.Default()
	}
	id, err := setupui.LoadIdentity(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if id.DeviceID == uuid.Nil || id.ChannelID == uuid.Nil {
		return nil, fmt.Errorf("%w: run pairing first (device key %s)", ErrNotPaired, id.KeyID())
	}
	roots, err := loadRoots(getenv)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, errors.New("OP_BRIDGE_ROOT_PKS_FILE is not set")
	}
	adaptersPath := adaptersFile(cfg, getenv)
	lc, err := loadLocalConfig(adaptersPath)
	if err != nil {
		return nil, err
	}
	adapters, err := buildAdapters(lc.Printers, cfg.StateDir)
	if err != nil {
		return nil, err
	}
	built := false
	defer func() {
		if !built {
			closeAdapters(adapters)
		}
	}()
	app := &bridgeApp{cfg: cfg, id: id, roots: roots, adapters: adapters, specs: lc.Printers, log: logger, keys: map[string]ed25519.PublicKey{}, minutes: lc.AutoOffMinutes}
	if app.minutes == 0 {
		app.minutes = 10
	}
	dedup, err := publisher.NewFileDedup(cfg.StateDir, app.serverNow)
	if err != nil {
		return nil, err
	}
	app.refreshKeys()
	verifier := &publisher.Verifier{Keys: app.key, DeviceID: id.DeviceID, ChannelID: id.ChannelID, Now: app.serverNow,
		Dedup: dedup, IngestHosts: lc.IngestHosts}
	var policy publisher.StartPolicy
	if lc.RemoteStart == policyWhilePrinting {
		policy = whilePrintingPolicy
	}
	app.verifier, app.policy = verifier, policy
	pusher := &publisher.RTMPPusher{
		FFmpegPath: func(ctx context.Context) (string, error) {
			return bridgeffmpeg.Ensure(ctx, cfg.StateDir)
		},
	}
	app.ctl, err = publisher.New(publisher.Options{Adapters: adapters, Pusher: pusher, Verifier: verifier,
		Logger: logger, Policy: policy})
	if err != nil {
		return nil, err
	}
	built = true
	return app, nil
}

// refreshKeys re-derives the command signing keys from the pinned, root-verified keyset.
func (a *bridgeApp) refreshKeys() {
	keys := map[string]ed25519.PublicKey{}
	var expiry time.Time
	if env := a.id.PinnedKeyset(); env != nil {
		if ks, err := crypto.VerifyKeyset(a.roots, env, 0, a.serverNow()); err == nil {
			expiry = ks.ExpiresAt
			for kid, pk := range ks.CmdSigningKeys {
				keys[kid] = pk
			}
		} else {
			a.log.Warn("pinned keyset rejected; commands will be refused", "err", err)
		}
	}
	a.mu.Lock()
	a.keys = keys
	a.keyExpiry = expiry
	a.mu.Unlock()
}

func (a *bridgeApp) key(kid string) (ed25519.PublicKey, bool) {
	now := a.serverNow()
	a.mu.Lock()
	defer a.mu.Unlock()
	pk, ok := a.keys[kid]
	return pk, ok && now.Before(a.keyExpiry)
}

func (a *bridgeApp) serverNow() time.Time {
	a.mu.Lock()
	s := a.current
	a.mu.Unlock()
	if s != nil {
		return s.ServerNow()
	}
	return time.Now().UTC()
}

// serveSession renews the publish lease on every heartbeat_ack and applies
// inbound commands until the session ends.
func (a *bridgeApp) serveSession(ctx context.Context, s session) {
	a.mu.Lock()
	a.current = s
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.current = nil
		a.mu.Unlock()
	}()
	a.refreshKeys()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.Done():
			cancel()
		case <-sctx.Done():
		}
	}()
	actions := agent.Actions{Verifier: a.verifier, Adapters: a.adapters, Key: a.id.PrivateKey, Controller: a.ctl}
	if err := s.SendPrinters(sctx, printerInfos(a.adapters, a.specs)); err != nil && sctx.Err() == nil {
		a.log.Warn("printer sync failed", "err", err)
	}
	a.poll(sctx, s, time.Now)
	a.syncModels(sctx, s)
	go func() {
		t := time.NewTicker(heartbeatInterval)
		defer t.Stop()
		for {
			if _, err := s.Heartbeat(sctx); err == nil && sctx.Err() == nil {
				a.ctl.RenewLease()
			} else if sctx.Err() == nil {
				a.log.Warn("heartbeat failed", "err", err)
			}
			select {
			case <-sctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.Done():
			return
		case msg, ok := <-s.Commands():
			if !ok || sctx.Err() != nil {
				return
			}
			// Done and a buffered command can be ready in the same select.
			select {
			case <-s.Done():
				return
			default:
			}
			result, err := actions.Handle(sctx, msg.Envelope)
			if err != nil {
				a.log.Warn("command rejected")
			} else if result != nil && s.SendResult(sctx, result) != nil {
				return
			}
		}
	}
}

// runBridge reconnects with exponential backoff + full jitter; the lease
// watchdog stops publishing within 15 s of losing the Control Plane.
func (a *bridgeApp) run(ctx context.Context, dial func(context.Context) (session, error)) {
	go a.ctl.Run(ctx)
	backoff := publisher.Backoff{Base: time.Second, Max: time.Minute}
	for attempt := 0; ctx.Err() == nil; {
		s, err := dial(ctx)
		if err != nil {
			delay := backoff.Delay(attempt)
			attempt++
			a.log.Warn("control plane connect failed", "err", err, "retry_in", delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		attempt = 0
		a.serveSession(ctx, s)
		_ = s.Close()
	}
}

func (a *bridgeApp) dialer(ctx context.Context) (session, error) {
	c, err := agent.Connect(ctx, agent.Config{ServerURL: a.cfg.ServerURL, BridgeVersion: version, Identity: a.id,
		RootPKs: a.roots, Adapters: a.adapters})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func run() int {
	if len(os.Args) > 1 && (os.Args[1] == "check-release" || os.Args[1] == "apply-release") {
		state := os.Getenv("OP_BRIDGE_STATE_DIR")
		if state == "" {
			state = "/var/lib/onlyprints-bridge"
		}
		dest, err := os.Executable()
		if err == nil {
			err = localRelease(context.Background(), os.Args[1:], state, dest, version, releaseRoots, os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	explicit, browser, err := setupFlags(os.Args[1:], os.Getenv("OP_BRIDGE_NO_BROWSER") == "1")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	desktop := explicit || interactive()
	cfg, err := bridgeConfig(desktop, os.Getenv)
	if err != nil {
		logging.NewRedactingLogger(os.Stderr, slog.LevelInfo).Error("invalid configuration", "service", "bridge", "err", err)
		return 2
	}
	logger := logging.NewRedactingLogger(os.Stderr, cfg.LogLevel).With("service", "bridge", "version", version)
	slog.SetDefault(logger)

	ctx, stop := lifecycle.SignalContext(context.Background())
	defer stop()

	if err := setupui.PrepareDir(cfg.StateDir); err != nil {
		logger.Error("cannot secure bridge directory")
		return 1
	}
	unlock, err := lockBridge(cfg.StateDir)
	if err != nil {
		logger.Error("cannot lock bridge directory")
		return 1
	}
	defer unlock()
	if explicit || desktop && needsSetup(cfg, os.Getenv) {
		if err := wizard(ctx, cfg, browser); err != nil {
			logger.Error("Ошибка запуска мастера", "err", err)
			return 1
		}
		if ctx.Err() != nil {
			return 0
		}
	}
	app, err := buildBridge(cfg, os.Getenv, logger)
	if err != nil {
		logger.Error("failed to initialize bridge", "err", err)
		return 1
	}
	logger.Info("started", "server_url", cfg.ServerURL, "printers", len(app.adapters))
	app.run(ctx, app.dialer)
	closeAdapters(app.adapters)
	logger.Info("stopped")
	return 0
}
