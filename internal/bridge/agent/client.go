// Package agent implements the OnlyPrints Bridge WSS client with direct TLS 1.3,
// RFC 9266 tls-exporter channel binding, mutual Ed25519 authentication,
// platform_root keyset verification, and server-signed clock-offset tracking.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/model3d"
)

const (
	defaultDialTimeout      = 15 * time.Second
	defaultHandshakeTimeout = 10 * time.Second
	defaultWriteTimeout     = 5 * time.Second
	defaultMaxClockSkew     = 24 * time.Hour
	maxSessionLifetime      = 24 * time.Hour
	commandBufferSize       = 16
)

var (
	// ErrUntrustedKeyset is returned when the server_keyset cannot be verified
	// against the pinned platform_root keys, is corrupt, expired, backdated
	// before the trusted time floor, or attempts a version rollback.
	ErrUntrustedKeyset = errors.New("bridge/agent: untrusted or invalid server keyset")
	// ErrInvalidServerSignature is returned when AuthOKMessage.SigS fails Ed25519
	// verification against the certified bridge_server_auth_pk.
	ErrInvalidServerSignature = errors.New("bridge/agent: invalid server auth signature")
	// ErrHandshakeFailed is returned for structural or transport handshake failures.
	ErrHandshakeFailed = errors.New("bridge/agent: handshake failed")
	// ErrClosed is returned when an operation is attempted on a closed client.
	ErrClosed = errors.New("bridge/agent: client closed")
)

// Config configures a Bridge WSS client connection.
type Config struct {
	ServerURL        string
	ServerHost       string // optional override; defaults to ServerURL hostname
	BridgeVersion    string // defaults to "dev"
	Identity         *identity.Identity
	RootPKs          []ed25519.PublicKey
	TLSConfig        *tls.Config // optional base TLS config; MinVersion is always forced >= TLS 1.3
	ExtraHeaders     http.Header // optional extra HTTP headers (e.g. for tests)
	Adapters         []adapter.PrinterAdapter
	Now              func() time.Time // injectable local clock (defaults to time.Now)
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	MaxClockSkew     time.Duration // maximum tolerated local clock skew for keyset expiry lower bound (default 24h)
}

// Client is an authenticated Bridge WebSocket session with a continuous
// background read loop that automatically responds to server Ping frames and
// dispatches inbound frames.
type Client struct {
	conn             *websocket.Conn
	transport        *http.Transport
	now              func() time.Time
	sessionID        uuid.UUID
	connEpoch        uint64
	sessionExpiresAt time.Time
	adapters         []adapter.PrinterAdapter
	clockOffset      time.Duration // derived strictly from Ed25519-signed AuthOK.ServerTime

	readCancel context.CancelFunc
	wg         sync.WaitGroup
	hbAckCh    chan bridgev1.HeartbeatAckMessage
	cmdCh      chan bridgev1.CommandMessage
	closedCh   chan struct{}
	doneOnce   sync.Once

	writeMu sync.Mutex
	hbMu    sync.Mutex

	mu      sync.Mutex
	closed  bool
	readErr error
}

// Connect dials ServerURL over TLS 1.3 (disallowing HTTP redirects), extracts
// RFC 9266 tls-exporter channel binding from the final TLS 1.3 response state,
// performs mutual Ed25519 handshake, verifies ServerKeyset against RootPKs and
// an independent time floor, verifies SigS, starts the background read loop,
// and returns a ready Client. Any verification failure closes the connection immediately.
func Connect(ctx context.Context, cfg Config) (*Client, error) {
	u, err := validateConfig(&cfg)
	if err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	bridgeVer := cfg.BridgeVersion
	if bridgeVer == "" {
		bridgeVer = "dev"
	}
	if bridgev1.Display(bridgeVer) != bridgeVer {
		return nil, ErrHandshakeFailed
	}
	serverHost := strings.ToLower(strings.TrimSpace(cfg.ServerHost))
	if serverHost == "" {
		serverHost = strings.ToLower(u.Hostname())
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = defaultHandshakeTimeout
	}
	maxClockSkew := cfg.MaxClockSkew
	if maxClockSkew <= 0 {
		maxClockSkew = defaultMaxClockSkew
	}

	// [B6] Verify any locally pinned keyset strictly BEFORE dialing: a corrupt
	// or untrusted pinned keyset MUST fail closed instead of resetting minVersion to 0.
	pinnedEnv, persistedVer, persistedTimeFloor := cfg.Identity.PinnedState()
	var pinnedKS *crypto.ServerKeyset
	pinnedFloorVer := persistedVer
	if pinnedEnv != nil {
		ks, perr := verifyPinnedKeysetSignature(cfg.RootPKs, pinnedEnv)
		if perr != nil {
			return nil, fmt.Errorf("%w: pinned keyset invalid: %w", ErrUntrustedKeyset, perr)
		}
		pinnedKS = ks
		if ks.Version > pinnedFloorVer {
			pinnedFloorVer = ks.Version
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{"http/1.1"}

	var (
		tlsMu       sync.Mutex
		dialedState *tls.ConnectionState
	)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    tlsCfg,
	}
	tr := &http.Transport{
		DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			tc, ok := c.(*tls.Conn)
			if !ok {
				_ = c.Close()
				return nil, fmt.Errorf("%w: non-TLS connection", ErrHandshakeFailed)
			}
			st := tc.ConnectionState()
			if st.Version != tls.VersionTLS13 {
				_ = tc.Close()
				return nil, fmt.Errorf("%w: %w", ErrHandshakeFailed, bridgev1.ErrTLS13Required)
			}
			tlsMu.Lock()
			dialedState = &st
			tlsMu.Unlock()
			return tc, nil
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}

	// [B3] Forbid HTTP redirects so channel binding always binds to the exact dialed TLS 1.3 peer.
	httpClient := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	conn, resp, err := websocket.Dial(dialCtx, cfg.ServerURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: cfg.ExtraHeaders,
	})
	dialCancel()
	if err != nil {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("%w: dial: %w", ErrHandshakeFailed, err)
	}

	abort := func(code websocket.StatusCode, reason string, cause error) (*Client, error) {
		_ = conn.Close(code, reason)
		_ = conn.CloseNow()
		tr.CloseIdleConnections()
		return nil, cause
	}

	// [B3] Derive RFC 9266 tls-exporter from the final 101 response TLS state
	// (falling back only if Transport didn't populate resp.TLS) and require TLS 1.3 BEFORE sending auth.
	var finalTLS *tls.ConnectionState
	if resp != nil && resp.TLS != nil {
		finalTLS = resp.TLS
	} else {
		tlsMu.Lock()
		finalTLS = dialedState
		tlsMu.Unlock()
	}
	if finalTLS == nil || !finalTLS.HandshakeComplete || finalTLS.Version != tls.VersionTLS13 {
		return abort(websocket.StatusPolicyViolation, "tls 1.3 required", fmt.Errorf("%w: %w", ErrHandshakeFailed, bridgev1.ErrTLS13Required))
	}
	tlsExporter, err := bridgev1.ExportTLSChannelBinding(finalTLS)
	if err != nil {
		return abort(websocket.StatusPolicyViolation, "tls channel binding required", fmt.Errorf("%w: %w", ErrHandshakeFailed, err))
	}

	conn.SetReadLimit(bridgev1.HandshakeMaxFrameBytes)

	hsCtx, hsCancel := context.WithTimeout(ctx, hsTimeout)
	defer hsCancel()

	// 1. Read HelloMessage.
	msgType, rawHello, err := conn.Read(hsCtx)
	if err != nil {
		return abort(websocket.StatusNormalClosure, "hello read failed", fmt.Errorf("%w: read hello: %w", ErrHandshakeFailed, err))
	}
	if msgType != websocket.MessageText {
		return abort(websocket.StatusPolicyViolation, "unexpected frame type", fmt.Errorf("%w: hello must be text", ErrHandshakeFailed))
	}
	var hello bridgev1.HelloMessage
	if err := bridgev1.DecodeStrict(rawHello, &hello); err != nil {
		return abort(websocket.StatusPolicyViolation, "malformed hello", fmt.Errorf("%w: decode hello: %w", ErrHandshakeFailed, err))
	}
	if hello.Type != bridgev1.TypeHello ||
		hello.V != bridgev1.ProtocolVersion ||
		hello.SessionID == uuid.Nil ||
		len(hello.ServerNonce) != bridgev1.NonceLen ||
		isAllZero(hello.ServerNonce) ||
		hello.ServerTime <= 0 {
		return abort(websocket.StatusPolicyViolation, "invalid hello", fmt.Errorf("%w: invalid hello fields", ErrHandshakeFailed))
	}

	// Advertise our currently valid pinned keyset version (or 0 if expired/unpinned so server sends current keyset).
	var advertisedVersion uint64
	if pinnedKS != nil {
		helloTime := time.UnixMilli(hello.ServerTime).UTC()
		if !helloTime.Before(pinnedKS.IssuedAt) && helloTime.Before(pinnedKS.ExpiresAt) {
			advertisedVersion = pinnedKS.Version
		}
	}

	// 2. Build and send AuthMessage.
	clientNonce := make([]byte, bridgev1.NonceLen)
	if _, err := rand.Read(clientNonce); err != nil {
		return abort(websocket.StatusInternalError, "entropy failed", fmt.Errorf("%w: nonce: %w", ErrHandshakeFailed, err))
	}
	clientTranscript, err := bridgev1.ClientAuthTranscript(
		tlsExporter,
		hello.SessionID[:],
		hello.ServerNonce,
		clientNonce,
		cfg.Identity.DeviceID[:],
		bridgev1.ProtocolVersion,
		serverHost,
		bridgeVer,
	)
	if err != nil {
		return abort(websocket.StatusInternalError, "transcript failed", fmt.Errorf("%w: %w", ErrHandshakeFailed, err))
	}
	authMsg := bridgev1.AuthMessage{
		Type:            bridgev1.TypeAuth,
		DeviceID:        cfg.Identity.DeviceID,
		ProtocolVersion: bridgev1.ProtocolVersion,
		ClientNonce:     clientNonce,
		Alg:             "Ed25519",
		BridgeVersion:   bridgeVer,
		KeysetVersion:   advertisedVersion,
		SigC:            ed25519.Sign(cfg.Identity.PrivateKey, clientTranscript),
	}
	rawAuth, err := json.Marshal(authMsg)
	if err != nil {
		return abort(websocket.StatusInternalError, "marshal auth", fmt.Errorf("%w: %w", ErrHandshakeFailed, err))
	}
	if err := conn.Write(hsCtx, websocket.MessageText, rawAuth); err != nil {
		return abort(websocket.StatusNormalClosure, "write auth failed", fmt.Errorf("%w: write auth: %w", ErrHandshakeFailed, err))
	}

	// 3. Read AuthOKMessage.
	msgType, rawOK, err := conn.Read(hsCtx)
	if err != nil {
		// Preserve close error so callers can inspect websocket.CloseStatus(err).
		_ = conn.CloseNow()
		tr.CloseIdleConnections()
		return nil, err
	}
	if msgType != websocket.MessageText {
		return abort(websocket.StatusPolicyViolation, "unexpected frame type", fmt.Errorf("%w: auth_ok must be text", ErrHandshakeFailed))
	}
	var authOK bridgev1.AuthOKMessage
	if err := bridgev1.DecodeStrict(rawOK, &authOK); err != nil {
		return abort(websocket.StatusPolicyViolation, "malformed auth_ok", fmt.Errorf("%w: decode auth_ok: %w", ErrHandshakeFailed, err))
	}
	if authOK.Type != bridgev1.TypeAuthOK ||
		authOK.ConnectionEpoch == 0 ||
		authOK.ServerTime <= 0 ||
		authOK.SessionExpiresAt <= authOK.ServerTime ||
		authOK.SessionExpiresAt-authOK.ServerTime > maxSessionLifetime.Milliseconds() ||
		len(authOK.SigS) != ed25519.SignatureSize {
		return abort(websocket.StatusPolicyViolation, "invalid auth_ok", fmt.Errorf("%w: invalid auth_ok fields", ErrHandshakeFailed))
	}

	// 4. [B7] Verify server_time against BOTH lower and upper independent trusted bounds:
	// lower = max(localNow - maxClockSkew, persistedTimeFloor) prevents backdating expired keys;
	// upper = localNow + maxClockSkew prevents a compromised key from poisoning last_verified_time into the future.
	localNow := nowFn().UTC()
	minTrustedTime := localNow.Add(-maxClockSkew)
	if !persistedTimeFloor.IsZero() && persistedTimeFloor.After(minTrustedTime) {
		minTrustedTime = persistedTimeFloor
	}
	maxTrustedTime := localNow.Add(maxClockSkew)
	serverTime := time.UnixMilli(authOK.ServerTime).UTC()
	if serverTime.Before(minTrustedTime) || serverTime.After(maxTrustedTime) {
		return abort(websocket.StatusPolicyViolation, "server time outside trusted bounds", fmt.Errorf("%w: server_time %s outside [%s, %s]", ErrUntrustedKeyset, serverTime.Format(time.RFC3339), minTrustedTime.Format(time.RFC3339), maxTrustedTime.Format(time.RFC3339)))
	}

	// 5. Verify server_keyset against platform_root with anti-rollback floor.
	var verifiedKS *crypto.ServerKeyset
	var persistKeysetEnv *crypto.SignedEnvelope
	if authOK.ServerKeyset != nil {
		minVer := pinnedFloorVer
		if pinnedEnv != nil &&
			bytes.Equal(authOK.ServerKeyset.RawPayload, pinnedEnv.RawPayload) &&
			bytes.Equal(authOK.ServerKeyset.Sig, pinnedEnv.Sig) &&
			pinnedFloorVer > 0 {
			minVer = pinnedFloorVer - 1
		}
		ks, kerr := crypto.VerifyKeyset(cfg.RootPKs, authOK.ServerKeyset, minVer, serverTime)
		if kerr != nil {
			return abort(websocket.StatusPolicyViolation, "untrusted server keyset", fmt.Errorf("%w: %w", ErrUntrustedKeyset, kerr))
		}
		verifiedKS = ks
		persistKeysetEnv = authOK.ServerKeyset
	} else {
		if pinnedEnv == nil {
			return abort(websocket.StatusPolicyViolation, "missing server keyset", fmt.Errorf("%w: server omitted keyset and none pinned", ErrUntrustedKeyset))
		}
		minVer := uint64(0)
		if pinnedFloorVer > 0 {
			minVer = pinnedFloorVer - 1
		}
		ks, kerr := crypto.VerifyKeyset(cfg.RootPKs, pinnedEnv, minVer, serverTime)
		if kerr != nil {
			return abort(websocket.StatusPolicyViolation, "pinned server keyset invalid", fmt.Errorf("%w: %w", ErrUntrustedKeyset, kerr))
		}
		verifiedKS = ks
		persistKeysetEnv = pinnedEnv
	}

	// 6. Verify server mutual-auth signature SigS against certified bridge_server_auth_pk.
	serverTranscript, err := bridgev1.ServerAuthTranscript(
		tlsExporter,
		hello.SessionID[:],
		clientNonce,
		hello.ServerNonce,
		cfg.Identity.DeviceID[:],
		bridgev1.ProtocolVersion,
		authOK.ConnectionEpoch,
		authOK.ServerTime,
		authOK.SessionExpiresAt,
	)
	if err != nil {
		return abort(websocket.StatusPolicyViolation, "server transcript failed", fmt.Errorf("%w: %w", ErrHandshakeFailed, err))
	}
	if !verifyWithAnyKey(verifiedKS.BridgeAuthKeys, serverTranscript, authOK.SigS) {
		return abort(websocket.StatusPolicyViolation, "invalid server signature", ErrInvalidServerSignature)
	}

	// 7. [B6] Atomically persist verified keyset_version and last_verified_time AFTER SigS verification.
	if err := cfg.Identity.RecordVerifiedHandshake(persistKeysetEnv, verifiedKS.Version, serverTime); err != nil {
		return abort(websocket.StatusInternalError, "persist handshake state failed", fmt.Errorf("%w: persist state: %w", ErrUntrustedKeyset, err))
	}

	offset := serverTime.Sub(localNow)
	conn.SetReadLimit(bridgev1.RuntimeMaxFrameBytes)

	adaptersCopy := make([]adapter.PrinterAdapter, len(cfg.Adapters))
	copy(adaptersCopy, cfg.Adapters)

	readCtx, readCancel := context.WithCancel(context.Background())
	client := &Client{
		conn:             conn,
		transport:        tr,
		now:              nowFn,
		sessionID:        hello.SessionID,
		connEpoch:        authOK.ConnectionEpoch,
		sessionExpiresAt: time.UnixMilli(authOK.SessionExpiresAt).UTC(),
		adapters:         adaptersCopy,
		clockOffset:      offset,
		readCancel:       readCancel,
		hbAckCh:          make(chan bridgev1.HeartbeatAckMessage, 1),
		cmdCh:            make(chan bridgev1.CommandMessage, commandBufferSize),
		closedCh:         make(chan struct{}),
	}

	// [B9] Start continuous background readLoop so coder/websocket automatically
	// answers server Ping frames even when the Bridge is idle.
	client.wg.Add(1)
	go client.readLoop(readCtx)

	return client, nil
}

func (c *Client) signalDone() { c.doneOnce.Do(func() { close(c.closedCh) }) }

func (c *Client) rejectSession(reason string) {
	c.signalDone()
	_ = c.conn.Close(websocket.StatusPolicyViolation, reason)
}

func (c *Client) readLoop(ctx context.Context) {
	defer c.wg.Done()
	defer func() {
		c.signalDone()
		close(c.cmdCh)
		for range c.cmdCh {
		}
	}()

	for {
		msgType, data, err := c.conn.Read(ctx)
		if err != nil {
			c.mu.Lock()
			c.readErr = err
			c.mu.Unlock()
			return
		}
		if msgType != websocket.MessageText {
			c.rejectSession("text frames only")
			return
		}
		frameType, err := bridgev1.PeekType(data)
		if err != nil {
			c.rejectSession("malformed frame")
			return
		}
		switch frameType {
		case bridgev1.TypeHeartbeatAck:
			var ack bridgev1.HeartbeatAckMessage
			if err := bridgev1.DecodeStrict(data, &ack); err != nil || ack.ServerTime <= 0 {
				c.rejectSession("malformed heartbeat_ack")
				return
			}
			// Deliver latest ack without blocking the readLoop.
			select {
			case c.hbAckCh <- ack:
			default:
				select {
				case <-c.hbAckCh:
				default:
				}
				select {
				case c.hbAckCh <- ack:
				default:
				}
			}
		case bridgev1.TypeCommand:
			var cmd bridgev1.CommandMessage
			if err := bridgev1.DecodeStrict(data, &cmd); err != nil || cmd.Envelope == nil {
				c.rejectSession("malformed command")
				return
			}
			select {
			case c.cmdCh <- cmd:
			case <-ctx.Done():
				return
			default:
				c.mu.Lock()
				c.readErr = errors.New("bridge agent: command queue overflow")
				c.mu.Unlock()
				c.rejectSession("command queue overflow")
				return
			}
		default:
			c.rejectSession("unsupported frame type")
			return
		}
	}
}

// SessionID returns the server-assigned UUIDv7 session identifier.
func (c *Client) SessionID() uuid.UUID { return c.sessionID }

// ConnectionEpoch returns the monotonic server connection epoch for this session.
func (c *Client) ConnectionEpoch() uint64 { return c.connEpoch }

// SessionExpiresAt returns the signed session expiry timestamp in UTC.
func (c *Client) SessionExpiresAt() time.Time { return c.sessionExpiresAt }

// ClockOffset returns (serverTime - localNow) derived strictly from the
// Ed25519-signed AuthOKMessage.ServerTime (never overwritten by unsigned frames).
func (c *Client) ClockOffset() time.Duration {
	return c.clockOffset
}

// ServerNow estimates current UTC server time from the local clock plus ClockOffset.
func (c *Client) ServerNow() time.Time {
	return c.now().UTC().Add(c.clockOffset)
}

// Adapters returns a defensive copy of the attached PrinterAdapters.
func (c *Client) Adapters() []adapter.PrinterAdapter {
	out := make([]adapter.PrinterAdapter, len(c.adapters))
	copy(out, c.adapters)
	return out
}

// Commands returns the inbound channel delivering signed command envelopes read
// by the background readLoop.
func (c *Client) Commands() <-chan bridgev1.CommandMessage {
	return c.cmdCh
}

// Done is closed as soon as the session ends, before WebSocket shutdown.
func (c *Client) Done() <-chan struct{} {
	return c.closedCh
}

// Heartbeat exchanges a heartbeat/heartbeat_ack pair with the Control Plane and
// returns the server timestamp. It does NOT overwrite the signed ClockOffset.
func (c *Client) Heartbeat(ctx context.Context) (time.Time, error) {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()

	// Drain any stale ack before writing the new heartbeat.
	select {
	case <-c.hbAckCh:
	default:
	}

	hb := bridgev1.HeartbeatMessage{
		Type:   bridgev1.TypeHeartbeat,
		SentAt: c.ServerNow().UnixMilli(),
	}
	raw, err := json.Marshal(hb)
	if err != nil {
		return time.Time{}, err
	}
	if err := c.writeText(ctx, raw); err != nil {
		return time.Time{}, err
	}

	rctx, rcancel := context.WithTimeout(ctx, defaultWriteTimeout)
	defer rcancel()

	select {
	case ack := <-c.hbAckCh:
		return time.UnixMilli(ack.ServerTime).UTC(), nil
	case <-c.closedCh:
		c.mu.Lock()
		rerr := c.readErr
		c.mu.Unlock()
		if rerr != nil {
			return time.Time{}, rerr
		}
		return time.Time{}, ErrClosed
	case <-rctx.Done():
		return time.Time{}, rctx.Err()
	}
}

// SendTelemetry sends a strict TelemetryV1 snapshot frame to the Control Plane.
func (c *Client) SendTelemetry(ctx context.Context, tel *bridgev1.TelemetryV1) error {
	if tel == nil || !bridgev1.ValidRef(tel.LocalRef) || tel.SchemaVersion != bridgev1.TelemetrySchemaVersion {
		return errors.New("bridge/agent: invalid telemetry")
	}
	msg := bridgev1.TelemetryMessage{
		Type:      bridgev1.TypeTelemetry,
		Telemetry: *tel,
	}
	msg.Telemetry.Sanitize(true)
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return c.writeText(ctx, raw)
}

// SendModel splits a verified gzip-compressed OP3D payload into bounded frames
// and sends them sequentially to the Control Plane.
func (c *Client) SendModel(ctx context.Context, localRef, modelHash string, meshGzip []byte) error {
	if !bridgev1.ValidRef(localRef) || !bridgev1.ValidSHA256Hex(modelHash) ||
		len(meshGzip) == 0 || len(meshGzip) > model3d.MaxGzipBytes {
		return errors.New("bridge/agent: invalid model upload")
	}
	totalInt := (len(meshGzip) + bridgev1.MaxModelChunkBytes - 1) / bridgev1.MaxModelChunkBytes
	if totalInt <= 0 || totalInt > bridgev1.MaxModelChunks {
		return errors.New("bridge/agent: model exceeds chunk limit")
	}
	total := uint16(totalInt)
	for seq := uint16(0); seq < total; seq++ {
		start := int(seq) * bridgev1.MaxModelChunkBytes
		end := start + bridgev1.MaxModelChunkBytes
		if end > len(meshGzip) {
			end = len(meshGzip)
		}
		msg := bridgev1.ModelChunkMessage{
			Type:      bridgev1.TypeModelChunk,
			LocalRef:  localRef,
			ModelHash: modelHash,
			Seq:       seq,
			Total:     total,
			Data:      meshGzip[start:end],
		}
		raw, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		if err := c.writeText(ctx, raw); err != nil {
			return err
		}
	}
	return nil
}

// SendModelClear removes the active 3D print model on the channel when the job
// returns to idle or clears.
func (c *Client) SendModelClear(ctx context.Context, localRef string) error {
	if !bridgev1.ValidRef(localRef) {
		return errors.New("bridge/agent: invalid local_ref")
	}
	raw, err := json.Marshal(bridgev1.ModelClearMessage{
		Type:     bridgev1.TypeModelClear,
		LocalRef: localRef,
	})
	if err != nil {
		return err
	}
	return c.writeText(ctx, raw)
}

// SendPrinters announces the whitelisted printer descriptions (no addresses,
// serials or credentials) to the Control Plane.
func (c *Client) SendPrinters(ctx context.Context, printers []bridgev1.PrinterInfo) error {
	clean, err := bridgev1.ValidatePrinters(printers)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(bridgev1.PrintersMessage{Type: bridgev1.TypePrinters, Printers: clean})
	if err != nil {
		return err
	}
	return c.writeText(ctx, raw)
}

func (c *Client) writeText(ctx context.Context, raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, defaultWriteTimeout)
	defer cancel()
	return c.conn.Write(wctx, websocket.MessageText, raw)
}

// Close cleanly terminates the Bridge WebSocket session and waits for the
// background read loop goroutine to exit.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.wg.Wait()
		return nil
	}
	c.closed = true
	c.mu.Unlock()

	c.signalDone()
	c.readCancel()
	err := c.conn.Close(websocket.StatusNormalClosure, "closing")
	_ = c.conn.CloseNow()
	c.wg.Wait()
	c.transport.CloseIdleConnections()
	return err
}

func validateConfig(cfg *Config) (*url.URL, error) {
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: ServerURL must be an absolute wss:// URL", ErrHandshakeFailed)
	}
	if cfg.Identity == nil || len(cfg.Identity.PrivateKey) != ed25519.PrivateKeySize || cfg.Identity.DeviceID == uuid.Nil {
		return nil, fmt.Errorf("%w: valid paired Identity is required", ErrHandshakeFailed)
	}
	if len(cfg.RootPKs) == 0 {
		return nil, fmt.Errorf("%w: RootPKs are required", ErrHandshakeFailed)
	}
	return u, nil
}

// verifyPinnedKeysetSignature verifies the cryptographic signature and shape of
// a locally pinned keyset against rootPKs regardless of wall-clock expiry so an
// offline Bridge preserves its anti-rollback floor while failing closed on corruption.
func verifyPinnedKeysetSignature(rootPKs []ed25519.PublicKey, env *crypto.SignedEnvelope) (*crypto.ServerKeyset, error) {
	if env == nil {
		return nil, ErrUntrustedKeyset
	}
	var root ed25519.PublicKey
	for _, pk := range rootPKs {
		if crypto.ValidatePublicKey(pk) != nil {
			continue
		}
		if crypto.KeyID(pk) == env.KID {
			root = pk
			break
		}
	}
	if root == nil {
		return nil, fmt.Errorf("%w: unknown root kid", ErrUntrustedKeyset)
	}
	ks, err := crypto.VerifyAndDecode[crypto.ServerKeyset](root, crypto.DSTServerKeyset, env)
	if err != nil {
		return nil, err
	}
	if ks.Version == 0 || ks.IssuedAt.IsZero() || ks.ExpiresAt.IsZero() || !ks.ExpiresAt.After(ks.IssuedAt) {
		return nil, fmt.Errorf("%w: malformed keyset metadata", ErrUntrustedKeyset)
	}
	return &ks, nil
}

func verifyWithAnyKey(keys map[string][]byte, msg, sig []byte) bool {
	for _, pk := range keys {
		if crypto.ValidatePublicKey(pk) != nil {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
			return true
		}
	}
	return false
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
