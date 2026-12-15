// Package bambudirect talks to a Bambu Lab printer (X1, H2, P1, A1) directly in
// LAN mode without Home Assistant: telemetry over MQTT 3.1.1/TLS with a TOFU
// SPKI pin, RTSPS video via rtspgeneric, and a fail-closed chamber light blink.
// Serial, access code and printer address never leave the Bridge.
package bambudirect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const (
	defaultMQTTPort = "8883"
	rtspsPort       = "322"
	mqttUser        = "bblp"
	keepAlive       = 30 * time.Second
	writeTimeout    = 5 * time.Second
	// freshFor bounds the age of status, stage and light state used for a light action.
	freshFor = 5 * time.Second
	// pushallEvery limits full-state requests (P1/A1 firmware is sensitive to pushall floods).
	pushallEvery = 2 * time.Second
	subscribeID  = 1
)

var (
	// ErrSPKIMismatch stops MQTT until the owner confirms the new printer key locally.
	ErrSPKIMismatch = fmt.Errorf("%w: bambu_direct printer TLS key changed", adapter.ErrConfirmationRequired)
	errUnavailable  = errors.New("bambu_direct: printer unavailable")
	errConfig       = errors.New("bambu_direct: invalid local configuration")

	serialPattern = regexp.MustCompile(`^[A-Za-z0-9]{8,32}$`)
	accessPattern = regexp.MustCompile(`^[A-Za-z0-9]{8}$`)
	modelPattern  = regexp.MustCompile(`^[A-Za-z0-9 ._+()-]{1,40}$`)
)

// Config is strictly local (adapters.json, 0600). Host, Serial, AccessCode and
// RTSPURL are never returned by any method, logged or sent to the cloud.
type Config struct {
	LocalRef, Model, Host, Serial, AccessCode, RTSPURL, StateDir string
	ShowTaskName, ActionsEnabled                                 bool
	Pins                                                         rtspgeneric.PinStore
}

// Adapter is a direct LAN PrinterAdapter for Bambu Lab printers.
type Adapter struct {
	cfg                       Config
	host, addr, pinKey        string
	reportTopic, requestTopic string
	camera                    *rtspgeneric.Adapter
	refreshWait               time.Duration
	confirmWait               time.Duration
	skew                      atomic.Int64 // test clock offset

	mu       sync.Mutex // serializes light actions
	disabled atomic.Bool

	st sync.Mutex
	// Session state: reset on every connect/disconnect; ready only after a fresh
	// non-retained report on the subscribed session.
	sess        *conn
	ready       bool
	peerIP      string
	state       state
	statusAt    time.Time
	stageAt     time.Time
	light       string
	lightAt     time.Time
	lightSeq    uint64
	acks        map[string]ackRecord // ledctrl sequence_id -> ack result + lightSeq at ack time
	notify      chan struct{}
	linkErr     error
	observed    string
	lastPushall time.Time
	seq         uint64

	start sync.Once
	stop  context.CancelFunc
	done  chan struct{}
	wake  chan struct{}

	afterSession func() // test hook
}

// New validates cfg without touching the network; the MQTT session starts lazily.
func New(c Config) (*Adapter, error) {
	host, port, err := lan.ParseHost(c.Host, defaultMQTTPort)
	if c.Model == "" {
		c.Model = "Bambu Lab"
	}
	if err != nil || !bridgev1.ValidRef(c.LocalRef) || !serialPattern.MatchString(c.Serial) || !accessPattern.MatchString(c.AccessCode) ||
		!modelPattern.MatchString(c.Model) || !filepath.IsAbs(c.StateDir) || c.Pins == nil {
		return nil, errConfig
	}
	for _, s := range []string{c.LocalRef, c.Model} {
		if lan.ContainsSecret(s, c.Serial, c.AccessCode, host) {
			return nil, errors.New("bambu_direct: sensitive printer reference")
		}
	}
	a := &Adapter{cfg: c, host: host, addr: net.JoinHostPort(host, port), refreshWait: 2 * time.Second, confirmWait: 2 * time.Second,
		reportTopic: "device/" + c.Serial + "/report", requestTopic: "device/" + c.Serial + "/request",
		notify: make(chan struct{}), wake: make(chan struct{}, 1)}
	sum := sha256.Sum256([]byte("mqtt:" + a.addr))
	a.pinKey = "mqtt-" + hex.EncodeToString(sum[:16])
	rtsp := c.RTSPURL
	if rtsp == "" && rtspsModel(c.Model) {
		rtsp = (&url.URL{Scheme: "rtsps", User: url.UserPassword(mqttUser, c.AccessCode), Host: net.JoinHostPort(host, rtspsPort), Path: "/streaming/live/1"}).String()
	}
	if rtsp != "" {
		if a.camera, err = rtspgeneric.New(rtspgeneric.Config{LocalRef: c.LocalRef, Vendor: "bambu", Model: c.Model, RTSPURL: rtsp, Pins: c.Pins}); err != nil {
			return nil, errors.New("bambu_direct: invalid camera URL")
		}
	}
	return a, nil
}

// rtspsModel lists models with the built-in RTSPS (port 322) camera; P1/A1 use a proprietary JPEG stream.
func rtspsModel(m string) bool {
	m = strings.NewReplacer(" ", "", "-", "", "_", "").Replace(strings.ToUpper(m))
	switch strings.TrimPrefix(m, "BAMBULAB") {
	case "X1", "X1C", "X1E", "X1CARBON", "H2S", "H2D":
		return true
	}
	return false
}

func (a *Adapter) LocalRef() string { return a.cfg.LocalRef }
func (a *Adapter) Vendor() string   { return "bambu" }
func (a *Adapter) Model() string    { return a.cfg.Model }
func (a *Adapter) Capabilities() []string {
	if a.camera != nil {
		return []string{"telemetry", "chamber_light", "video_h264"}
	}
	return []string{"telemetry", "chamber_light"}
}

// String and LogValue never print the host, serial or access code.
func (a *Adapter) String() string       { return "bambu_direct(" + a.cfg.LocalRef + ")" }
func (a *Adapter) LogValue() slog.Value { return slog.StringValue(a.String()) }

// Camera exposes the RTSPS camera for local SPKI confirmation (nil without video).
func (a *Adapter) Camera() *rtspgeneric.Adapter { return a.camera }

// VideoSource returns the TOFU-pinned local RTSPS stream; ErrUnsupported without a camera.
func (a *Adapter) VideoSource(ctx context.Context) (adapter.VideoSource, error) {
	if a.camera == nil {
		return adapter.VideoSource{}, adapter.ErrUnsupported
	}
	return a.camera.VideoSource(ctx)
}

func (a *Adapter) now() time.Time { return time.Now().Add(time.Duration(a.skew.Load())) }

func (a *Adapter) ensureStarted() {
	a.start.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		a.stop, a.done = cancel, make(chan struct{})
		go func() {
			defer close(a.done)
			a.loop(ctx)
		}()
	})
}

// Close stops the MQTT session.
func (a *Adapter) Close() error {
	a.start.Do(func() { a.done = make(chan struct{}); close(a.done) })
	if a.stop != nil {
		a.stop()
	}
	<-a.done
	return nil
}

func (a *Adapter) loop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		a.st.Lock()
		blocked := a.linkErr != nil
		a.st.Unlock()
		if blocked {
			select {
			case <-ctx.Done():
				return
			case <-a.wake:
			}
			continue
		}
		connected, err := a.session(ctx)
		if a.afterSession != nil {
			a.afterSession()
		}
		if errors.Is(err, ErrSPKIMismatch) || errors.Is(err, rtspgeneric.ErrPinStoreCorrupt) {
			// verifyPin owns linkErr/observed; ConfirmSPKI may already have cleared them.
			continue // fail closed: the blocked check above waits for ConfirmSPKI
		}
		if connected {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (a *Adapter) tlsConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- verified by VerifyConnection against the TOFU SPKI pin.
		MinVersion:         tls.VersionTLS12,
		VerifyConnection:   a.verifyPin,
	}
}

func (a *Adapter) verifyPin(cs tls.ConnectionState) error {
	return a.checkPin(cs, false)
}

// Only a completed handshake proves possession of the private key.
func (a *Adapter) checkPin(cs tls.ConnectionState, commit bool) error {
	pin, err := rtspgeneric.SPKIPin(cs)
	if err != nil {
		return err
	}
	var known string
	if commit {
		known, _, err = a.cfg.Pins.GetOrPut(a.pinKey, pin)
	} else {
		var found bool
		known, found, err = a.cfg.Pins.Get(a.pinKey)
		if err == nil && !found {
			return nil
		}
	}
	if err != nil {
		a.st.Lock()
		a.linkErr = rtspgeneric.ErrPinStoreCorrupt
		a.st.Unlock()
		return rtspgeneric.ErrPinStoreCorrupt
	}
	if subtle.ConstantTimeCompare([]byte(known), []byte(pin)) != 1 {
		a.st.Lock()
		a.observed, a.linkErr = pin, ErrSPKIMismatch
		a.st.Unlock()
		return ErrSPKIMismatch
	}
	return nil
}

// PendingSPKI returns the observed MQTT key that caused ErrSPKIMismatch, for local display.
func (a *Adapter) PendingSPKI() string {
	a.st.Lock()
	defer a.st.Unlock()
	return a.observed
}

// ConfirmSPKI is called only from the local console/UI after the owner checks
// the new key; only the key currently pending confirmation is accepted.
func (a *Adapter) ConfirmSPKI(pinHex string) error {
	if b, err := hex.DecodeString(pinHex); err != nil || len(b) != sha256.Size {
		return errors.New("bambu_direct: invalid pin")
	}
	a.st.Lock()
	defer a.st.Unlock()
	if a.observed == "" || !errors.Is(a.linkErr, ErrSPKIMismatch) || subtle.ConstantTimeCompare([]byte(a.observed), []byte(pinHex)) != 1 {
		return errors.New("bambu_direct: pin is not the pending key")
	}
	if err := a.cfg.Pins.Put(a.pinKey, pinHex); err != nil {
		return err
	}
	a.linkErr, a.observed = nil, ""
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}

func clientID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "onlyprints-" + hex.EncodeToString(b)
}

// resetLocked drops every cached value: nothing from a previous session is trusted.
func (a *Adapter) resetLocked(sess *conn, peer string) {
	a.sess, a.ready, a.peerIP = sess, false, peer
	a.state = state{}
	a.statusAt, a.stageAt, a.lightAt, a.light = time.Time{}, time.Time{}, time.Time{}, ""
	a.lightSeq++
	a.acks = map[string]ackRecord{}
	close(a.notify)
	a.notify = make(chan struct{})
}

// session runs one MQTT connection; connected reports a successful CONNACK+SUBACK.
func (a *Adapter) session(ctx context.Context) (bool, error) {
	d := &tls.Dialer{NetDialer: lan.Dialer(), Config: a.tlsConfig()}
	dctx, cancel := context.WithTimeout(ctx, lan.Timeout)
	nc, err := d.DialContext(dctx, "tcp", a.addr)
	cancel()
	if err != nil {
		for _, e := range []error{ErrSPKIMismatch, rtspgeneric.ErrPinStoreCorrupt} {
			if errors.Is(err, e) {
				return false, e
			}
		}
		return false, errUnavailable
	}
	defer nc.Close()
	if err := a.checkPin(nc.(*tls.Conn).ConnectionState(), true); err != nil {
		return false, err
	}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	c := newConn(nc)
	_ = nc.SetReadDeadline(time.Now().Add(lan.Timeout))
	if c.write(connectPacket(clientID(), mqttUser, a.cfg.AccessCode, uint16(keepAlive/time.Second))) != nil {
		return false, errUnavailable
	}
	if p, err := c.expect(pktConnack); err != nil || len(p.body) != 2 || p.body[1] != 0 {
		return false, errUnavailable
	}
	if c.write(subscribePacket(subscribeID, a.reportTopic)) != nil {
		return false, errUnavailable
	}
	if p, err := c.expect(pktSuback); err != nil || !validSuback(p, subscribeID) {
		return false, errUnavailable
	}
	peer := ""
	if h, _, err := net.SplitHostPort(nc.RemoteAddr().String()); err == nil {
		peer = h
	}
	a.st.Lock()
	a.resetLocked(c, peer)
	a.st.Unlock()
	defer func() {
		a.st.Lock()
		a.resetLocked(nil, "")
		a.st.Unlock()
		_ = c.write([]byte{pktDisconnect << 4, 0})
	}()
	_ = a.pushall(c, true)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		t := time.NewTicker(keepAlive / 2)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				if c.write([]byte{pktPingreq << 4, 0}) != nil {
					nc.Close()
					return
				}
			}
		}
	}()
	for {
		_ = nc.SetReadDeadline(time.Now().Add(keepAlive * 3 / 2))
		p, err := readPacket(c.r)
		if err != nil {
			return true, errUnavailable
		}
		if p.typ != pktPublish {
			continue
		}
		topic, payload, qos, id, err := parsePublish(p)
		if err != nil {
			return true, errUnavailable
		}
		if qos == 2 || (qos == 1 && id == 0) {
			continue // QoS 2 is never requested; a zero packet id is a protocol violation
		}
		if qos == 1 && c.write(frame(pktPuback<<4, binary.BigEndian.AppendUint16(nil, id))) != nil {
			return true, errUnavailable
		}
		if topic == a.reportTopic && p.flags&0x01 == 0 { // retained reports are history, not state
			a.handle(c, payload)
		}
	}
}

func (a *Adapter) nextSeq() string {
	a.st.Lock()
	defer a.st.Unlock()
	a.seq++
	return fmt.Sprint(a.seq)
}

// pushall requests a full report; force skips the flood limit (connect, restore check).
func (a *Adapter) pushall(c *conn, force bool) error {
	return a.pushallCtx(context.Background(), c, force)
}

func (a *Adapter) pushallCtx(ctx context.Context, c *conn, force bool) error {
	a.st.Lock()
	if !force && time.Since(a.lastPushall) < pushallEvery {
		a.st.Unlock()
		return nil
	}
	a.lastPushall = time.Now()
	a.st.Unlock()
	b, _ := json.Marshal(map[string]map[string]string{"pushing": {"sequence_id": a.nextSeq(), "command": "pushall"}})
	_, err := c.writeCtx(ctx, nil, publishPacket(a.requestTopic, b))
	return err
}

var errSession = errors.New("bambu_direct: session changed")

// sameSession reports whether sess is still the verified, unblocked session.
func (a *Adapter) sameSession(sess *conn) error {
	a.st.Lock()
	defer a.st.Unlock()
	if sess == nil || a.sess != sess || !a.ready || a.linkErr != nil {
		return errSession
	}
	return nil
}

// publish sends one request only on the given (verified) session; check runs
// atomically with the socket write, under the session write lock.
func (a *Adapter) publish(ctx context.Context, sess *conn, check func() error, payload []byte) (bool, error) {
	if sess == nil {
		return false, errSession
	}
	return sess.writeCtx(ctx, func() error {
		if err := a.sameSession(sess); err != nil {
			return err
		}
		if check != nil {
			return check()
		}
		return nil
	}, publishPacket(a.requestTopic, payload))
}
