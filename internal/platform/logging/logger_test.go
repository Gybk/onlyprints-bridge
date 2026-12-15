package logging

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

const secret = "sup3r-" + "s3cret-v4lue" // split so secret scanners do not flag the fixture

// withUserinfo builds scheme://user:<secret>@rest without a literal credential in the source.
func withUserinfo(scheme, user, rest string) string {
	return fmt.Sprintf("%s://%s:%s@%s", scheme, user, secret, rest)
}

func logOne(t *testing.T, fn func(l *slog.Logger)) (map[string]any, string) {
	t.Helper()
	var buf bytes.Buffer
	fn(NewRedactingLogger(&buf, slog.LevelDebug))
	line := strings.TrimSpace(buf.String())
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, line)
	}
	return m, line
}

func TestRedactsSensitiveKeys(t *testing.T) {
	keys := []string{
		"Authorization", "authorization", "Cookie", "Set-Cookie", "Webhook-Signature",
		"webhook_signature", "token", "session_token", "secret", "client_secret",
		"password", "private_key", "PrivateKey", "access_code", "jwt", "X-OP-CSRF", "api_key",
	}
	for _, k := range keys {
		m, line := logOne(t, func(l *slog.Logger) { l.Info("req", k, secret) })
		if m[k] != Redacted {
			t.Errorf("key %q not redacted: %s", k, line)
		}
		if strings.Contains(line, secret) {
			t.Errorf("key %q leaked secret: %s", k, line)
		}
	}
}

func TestKeepsNonSensitiveAttrs(t *testing.T) {
	m, _ := logOne(t, func(l *slog.Logger) {
		l.Info("hello", "channel_id", "c-1", "status", 200, "keyset_version", 7)
	})
	if m["channel_id"] != "c-1" || m["status"] != float64(200) || m["keyset_version"] != float64(7) {
		t.Fatalf("non-sensitive attrs altered: %v", m)
	}
	if m["msg"] != "hello" {
		t.Fatalf("msg altered: %v", m["msg"])
	}
}

func TestRedactsNestedGroups(t *testing.T) {
	m, line := logOne(t, func(l *slog.Logger) {
		l.Info("req", slog.Group("http",
			slog.String("method", "POST"),
			slog.Group("headers",
				slog.String("Authorization", "Bearer "+secret),
				slog.String("Cookie", "__Host-op_s="+secret),
				slog.String("Content-Type", "application/json"),
			),
		))
	})
	if strings.Contains(line, secret) {
		t.Fatalf("nested group leaked secret: %s", line)
	}
	headers := m["http"].(map[string]any)["headers"].(map[string]any)
	if headers["Authorization"] != Redacted || headers["Cookie"] != Redacted {
		t.Fatalf("nested headers not redacted: %v", headers)
	}
	if headers["Content-Type"] != "application/json" {
		t.Fatalf("benign nested header altered: %v", headers)
	}
}

func TestRedactsWholeSensitiveGroup(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("cfg", slog.Group("secret", slog.String("value", secret)))
	})
	if strings.Contains(line, secret) {
		t.Fatalf("sensitive group leaked: %s", line)
	}
	_, line = logOne(t, func(l *slog.Logger) {
		l.WithGroup("token").Info("cfg", "inner", secret)
	})
	if strings.Contains(line, secret) {
		t.Fatalf("sensitive WithGroup leaked: %s", line)
	}
}

func TestRedactsWithAttrs(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) {
		l.With("password", secret).Info("x")
	})
	if strings.Contains(line, secret) {
		t.Fatalf("With() attr leaked: %s", line)
	}
}

func TestMasksEmbeddedPatterns(t *testing.T) {
	cases := map[string]string{
		"bearer":         "calling upstream with Bearer " + secret,
		"bearer json":    `{"authorization":"Bearer ` + secret + `"}`,
		"jwt query":      "redirect to /cb?jwt=" + secret + "&x=1",
		"token query":    "GET /watch?token=" + secret,
		"access_token":   "url https://h/p?access_token=" + secret,
		"rtsps userinfo": withUserinfo("rtsps", "bblp", "printer.local:322/streaming/live/1"),
		"rtmps token":    "rtmps://ingest.example:443/live/path?token=" + secret,
		"rtsp userinfo":  withUserinfo("rtsp", "viewer", "camera.local/live"),
		"json token":     `{"token": "` + secret + `"}`,
		"header line":    "Cookie: __Host-op_s=" + secret,
	}
	for name, s := range cases {
		m, line := logOne(t, func(l *slog.Logger) { l.Info("event", "detail", s) })
		if strings.Contains(line, secret) {
			t.Errorf("%s: secret leaked: %s", name, line)
		}
		if !strings.Contains(m["detail"].(string), Redacted) {
			t.Errorf("%s: no redaction marker: %v", name, m["detail"])
		}
	}
}

func TestMasksPatternsInMessageAndErrors(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) {
		l.Error("dial "+withUserinfo("rtsps", "u", "cam/live")+" failed",
			"err", errors.New("auth Bearer "+secret+" rejected"))
	})
	if strings.Contains(line, secret) {
		t.Fatalf("message or error leaked: %s", line)
	}
}

func TestRedactsHeaderMapsAndURLs(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+secret)
	h.Set("Webhook-Signature", "t=1,v1="+secret)
	h.Set("Accept", "text/html")
	u, err := url.Parse(withUserinfo("rtsps", "bblp", "printer.local:322/live?token="+secret))
	if err != nil {
		t.Fatal(err)
	}
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("req", "headers", h, "upstream", u, "meta", map[string]string{"jwt": secret, "region": "eu"})
	})
	if strings.Contains(line, secret) {
		t.Fatalf("header map or URL leaked: %s", line)
	}
	if !strings.Contains(line, "text/html") || !strings.Contains(line, `"region":"eu"`) {
		t.Fatalf("benign data lost: %s", line)
	}
	if strings.Contains(line, "printer.local") {
		t.Fatalf("mDNS host leaked: %s", line)
	}
}

func TestLevelFiltering(t *testing.T) {
	var buf bytes.Buffer
	l := NewRedactingLogger(&buf, slog.LevelWarn)
	l.Info("dropped")
	if buf.Len() != 0 {
		t.Fatalf("info logged at warn level: %s", buf.String())
	}
	l.Warn("kept")
	if !strings.Contains(buf.String(), "kept") {
		t.Fatalf("warn not logged: %s", buf.String())
	}
}

type secretValuer struct{}

func (secretValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("token", secret), slog.String("kind", "demo"))
}

func TestRedactsLogValuer(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) { l.Info("x", "v", secretValuer{}) })
	if strings.Contains(line, secret) || !strings.Contains(line, "demo") {
		t.Fatalf("LogValuer not redacted correctly: %s", line)
	}
}

func TestRedactsKeyMarkerButKeepsPublicKeyMetadata(t *testing.T) {
	for _, k := range []string{"key", "Key", "app_data_key", "signing_key", "SigningKey", "experiment_key"} {
		m, line := logOne(t, func(l *slog.Logger) { l.Info("x", k, secret) })
		if m[k] != Redacted || strings.Contains(line, secret) {
			t.Errorf("key %q not redacted: %s", k, line)
		}
	}
	m, line := logOne(t, func(l *slog.Logger) {
		l.Info("x", "keyset_version", 7, "kid", "ed25519:0011", "key_id", 3)
	})
	if m["keyset_version"] != float64(7) || m["kid"] != "ed25519:0011" || m["key_id"] != float64(3) {
		t.Fatalf("public key metadata redacted: %s", line)
	}
	_, line = logOne(t, func(l *slog.Logger) { l.Info("loaded app_data_key=" + secret) })
	if strings.Contains(line, secret) {
		t.Fatalf("key=value in message leaked: %s", line)
	}
}

type credentials struct {
	User     string
	Password string
	APIKey   string `json:"api_key"`
	Region   string `json:"region"`
	Skipped  string `json:"-"`
	Inner    struct {
		Token string
		Note  string
	}
	hidden string
}

func TestRedactsCompositeValues(t *testing.T) {
	c := credentials{User: "alice", Password: secret, APIKey: secret, Region: "eu", Skipped: secret, hidden: secret}
	c.Inner.Token = secret
	c.Inner.Note = "Bearer " + secret
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("x",
			"list", []any{"Bearer " + secret, map[string]any{"token": secret, "ok": 1}, []string{"jwt=" + secret}},
			"creds", c,
			"creds_ptr", &c,
			"query", url.Values{"token": {secret}, "page": {"2"}},
			"raw", []byte(secret),
			"arr", [2]string{"password=" + secret, "fine"},
			"nested_map", map[string]map[string]string{"outer": {"private_key": secret, "name": "n"}},
		)
	})
	if strings.Contains(line, secret) {
		t.Fatalf("composite value leaked: %s", line)
	}
	for _, want := range []string{`"User":"alice"`, `"region":"eu"`, `"page":["2"]`, `"fine"`, `"name":"n"`, `"ok":1`} {
		if !strings.Contains(line, want) {
			t.Errorf("benign data %s lost: %s", want, line)
		}
	}
}

type outerValuer struct{}

func (outerValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("inner", secretValuer{}), slog.String("app_data_key", secret))
}

func TestRedactsNestedLogValuers(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("x", "v", outerValuer{}, "in_slice", []any{secretValuer{}}, "in_map", map[string]any{"v": secretValuer{}})
	})
	if strings.Contains(line, secret) || strings.Count(line, "demo") != 3 {
		t.Fatalf("nested LogValuer handled incorrectly: %s", line)
	}
}

type ptrErr struct{ msg string }

func (e *ptrErr) Error() string { return e.msg }

type panicErr struct{}

func (panicErr) Error() string { panic("boom") }

func TestTypedNilAndPanickingErrorsDoNotPanic(t *testing.T) {
	var typedNil *ptrErr
	var asErr error = typedNil
	_, line := logOne(t, func(l *slog.Logger) {
		l.Error("x", "err", asErr, "err2", typedNil, "err3", panicErr{}, "err4", []any{asErr})
	})
	if !strings.Contains(line, `"err":null`) || !strings.Contains(line, `"err3":"`+Redacted+`"`) {
		t.Fatalf("typed-nil or panicking error rendered unexpectedly: %s", line)
	}
}

type node struct {
	Name string
	Next *node
}

func TestCyclesAndDepthAreBounded(t *testing.T) {
	m := map[string]any{"name": "root"}
	m["self"] = m
	n := &node{Name: "a"}
	n.Next = n
	s := []any{nil}
	s[0] = s
	deep := any(secret)
	for range 20 {
		deep = map[string]any{"d": deep}
	}
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("x", "map", m, "node", n, "slice", s, "deep", deep)
	})
	if !strings.Contains(line, cycle) || !strings.Contains(line, truncated) || strings.Contains(line, secret) {
		t.Fatalf("cycle/depth not bounded: %s", line)
	}
	if !strings.Contains(line, `"name":"root"`) {
		t.Fatalf("cyclic map content lost: %s", line)
	}
}

func TestUserAttrsWithBuiltinKeysAreSanitized(t *testing.T) {
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("x", "time", "Bearer "+secret, "level", "token="+secret, "source", map[string]any{"password": secret})
	})
	if strings.Contains(line, secret) {
		t.Fatalf("user attr with builtin key leaked: %s", line)
	}
	if !strings.Contains(line, `"level":"INFO"`) {
		t.Fatalf("builtin level lost: %s", line)
	}
}

func TestRedactsMapAnyAnyAndUnknownMapKeys(t *testing.T) {
	type opaqueKey struct{ id int }
	m := map[any]any{
		"Authorization": "Bearer " + secret,
		"Cookie":        "__Host-op_s=" + secret,
		opaqueKey{1}:    secret,
		"safe":          "ok",
	}
	_, line := logOne(t, func(l *slog.Logger) { l.Info("x", "data", m) })
	if strings.Contains(line, secret) {
		t.Fatalf("map[any]any leaked secret: %s", line)
	}
	if !strings.Contains(line, `"safe":"ok"`) {
		t.Fatalf("benign map[any]any entry lost: %s", line)
	}
}

func TestMasksWebhookSignatureAndCookieEqualsInStrings(t *testing.T) {
	cases := []string{
		"webhook header Webhook-Signature=t=1700000000,v1=" + secret,
		"req Cookie=__Host-op_s=" + secret + "; other=1",
		"req Authorization=Bearer " + secret,
	}
	for _, c := range cases {
		_, line := logOne(t, func(l *slog.Logger) { l.Info("x", "detail", c) })
		if strings.Contains(line, secret) {
			t.Fatalf("string pattern leaked secret (%q): %s", c, line)
		}
	}
}

type deepGroupValuer struct{ remaining int }

func (d deepGroupValuer) LogValue() slog.Value {
	if d.remaining <= 0 {
		return slog.StringValue("bottom-" + secret)
	}
	return slog.GroupValue(slog.Any("next", deepGroupValuer{remaining: d.remaining - 1}))
}

type cyclicGroupValuer struct{ self *cyclicGroupValuer }

func (c *cyclicGroupValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("loop", c.self))
}

func TestLogValuerDeepAndCyclicGroupsAreBounded(t *testing.T) {
	c := &cyclicGroupValuer{}
	c.self = c

	_, line := logOne(t, func(l *slog.Logger) {
		l.With("with_deep", deepGroupValuer{remaining: 32}).Info(
			"x",
			"deep", deepGroupValuer{remaining: 32},
			"cyclic", c,
		)
	})
	if strings.Contains(line, "bottom-") || strings.Contains(line, secret) {
		t.Fatalf("deep LogValuer group bypassed depth limit: %s", line)
	}
	if !strings.Contains(line, truncated) {
		t.Fatalf("expected truncation marker for deep LogValuer: %s", line)
	}
	if !strings.Contains(line, cycle) {
		t.Fatalf("expected cycle marker for cyclic LogValuer: %s", line)
	}
}

// Fixtures for provider-style secrets are concatenated so the literals never
// appear in source (the public Bridge export audit forbids them).
var providerSecrets = []string{
	"wh" + "sec_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
	"sk" + "_live_" + "51Habc0123456789XYZabcdef",
	"sk" + "_test_" + "51Habc0123456789XYZabcdef",
	"rk" + "_live_" + "51Habc0123456789XYZabcdef",
	"rk" + "_test_" + "51Habc0123456789XYZabcdef",
}

func TestMasksPersonalAndNetworkData(t *testing.T) {
	cases := []struct {
		name, in, leak, want string
	}{
		{"email", "notify alice.smith+tag@example.com now", "alice.smith", "notify " + Redacted + " now"},
		{"public ipv4", "peer 203.0.113.7 rejected", "203.0.113.7", "peer " + Redacted + " rejected"},
		{"ipv4 with port", "dial tcp 198.51.100.4:8889: refused", "198.51.100.4", "dial tcp " + Redacted + ":8889: refused"},
		{"private ipv4", "lan 10.1.2.3", "10.1.2.3", "lan " + Redacted},
		{"cgnat ipv4", "tailnet 100.64.1.2", "100.64.1.2", "tailnet " + Redacted},
		{"ipv6 global", "peer 2001:db8::1 ok", "2001:db8::1", "peer " + Redacted + " ok"},
		{"ipv6 full", "peer 2001:0db8:0000:0000:0000:ff00:0042:8329", "ff00:0042", "peer " + Redacted},
		{"ipv6 bracketed port", "dial tcp [2001:db8:85a3::8a2e:370:7334]:443: timeout", "8a2e", "dial tcp " + Redacted + ":443: timeout"},
		{"ipv6 ula", "bridge fd12:3456:789a::1", "fd12", "bridge " + Redacted},
		{"ipv6 trailing punctuation", "peers fe80::, 2001:db8::1: refused", "2001", "peers " + Redacted + ", " + Redacted + ": refused"},
		{"ipv6 link-local zone", "iface fe80::1ff:fe23:4567:890a%eth0 up", "fe80", "iface " + Redacted + " up"},
		{"ipv4-mapped ipv6", "peer ::ffff:198.51.100.4", "198.51.100.4", "peer " + Redacted},
		{"mdns host", "camera printer-h2s.local:322 down", "printer-h2s", "camera " + Redacted + ":322 down"},
		{"legacy share path", "GET /s/abc123def456?x=1", "abc123def456", "GET /s/" + Redacted + "?x=1"},
		{"share url", "open https://example.com/s/abc123def456", "abc123def456", "open https://example.com/s/" + Redacted},
		{"media path", "read p/0123456789abcdef0123456789abcdef/whep", "0123456789abcdef", "read p/" + Redacted + "/whep"},
	}
	for _, c := range cases {
		if got := MaskString(c.in); got != c.want || strings.Contains(got, c.leak) {
			t.Errorf("%s: MaskString(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	for _, s := range providerSecrets {
		if got := MaskString("configured " + s + " ok"); got != "configured "+Redacted+" ok" {
			t.Errorf("provider secret not masked: %q", got)
		}
	}
}

func TestKeepsBenignIdentifiers(t *testing.T) {
	for _, s := range []string{
		"0193c5a4-0000-7000-8000-000000000001",
		"550e8400-e29b-41d4-a716-446655440000",
		"0123456789abcdef0123456789abcdef",
		"stream 0123456789abcdef0123456789abcdef",
		"mediamtx 1.22.1",
		"version sha-3b38ce6",
		"2026-12-15T10:00:00Z",
		"2026-12-15T10:00:00.123+01:00",
		"started at 10:00:00",
		"POST /api/v1/channels/{ref}/playback",
		"PATCH /whep/s/{id}",
		"retry in 1.5s",
		"kid ed25519:0011",
		"listen 127.0.0.1:8660",
		"listen 0.0.0.0:8661",
		"listen [::1]:8080",
		"listen [::]:8080",
		"localhost:8080",
		"tz time.Local",
	} {
		if got := MaskString(s); got != s {
			t.Errorf("benign value altered: %q -> %q", s, got)
		}
	}
}

type peerInfo struct {
	Email string `json:"email"`
	Peer  string
	Path  string
	Note  string
}

func TestMasksNetworkDataInCompositeValues(t *testing.T) {
	p := peerInfo{Email: "bob@example.com", Peer: "[fd00::5]:443", Path: "/s/abc123def456", Note: "channel 0193c5a4-0000-7000-8000-000000000001"}
	_, line := logOne(t, func(l *slog.Logger) {
		l.Info("x",
			"peer", p,
			"nested", map[string]any{"a": map[string]any{"addr": "203.0.113.7", "host": "cam.local"}},
			"list", []string{"fe80::1", "p/0123456789abcdef0123456789abcdef"},
		)
	})
	for _, leak := range []string{"bob@", "fd00", "abc123def456", "203.0.113.7", "cam.local", "fe80", "0123456789abcdef"} {
		if strings.Contains(line, leak) {
			t.Errorf("composite value leaked %q: %s", leak, line)
		}
	}
	if !strings.Contains(line, "0193c5a4-0000-7000-8000-000000000001") {
		t.Errorf("uuid lost: %s", line)
	}
}

const mediaHex = "0123456789abcdef0123456789abcdef"

func TestSanitizesURLErrors(t *testing.T) {
	ue := &url.Error{
		Op:  "Post",
		URL: "http://mediamtx:8889/p/" + mediaHex + "/whep?csrf=" + secret + "&page=2",
		Err: &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 8889}, Err: syscall.ECONNREFUSED},
	}
	err := fmt.Errorf("whep upstream: %w", ue)
	m, line := logOne(t, func(l *slog.Logger) { l.Warn("x", "err", err, "list", []any{err}) })
	for _, leak := range []string{mediaHex, secret, "203.0.113.9"} {
		if strings.Contains(line, leak) {
			t.Errorf("url.Error leaked %q: %s", leak, line)
		}
	}
	got, _ := m["err"].(string)
	for _, want := range []string{"whep upstream: Post", "mediamtx:8889/p/" + Redacted + "/whep", "page=2", "connection refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("url.Error lost %q: %q", want, got)
		}
	}
}

// sqlStateErr mimics a driver error exposing SQLState(); its Error() deliberately
// includes Detail so the test proves the sanitizer never relies on Error().
type sqlStateErr struct {
	Severity, Code, Message, Detail, Hint, Where, ConstraintName string
}

func (e *sqlStateErr) Error() string {
	return e.Severity + ": " + e.Message + " (SQLSTATE " + e.Code + ") " + e.Detail + " " + e.Hint + " " + e.Where
}

func (e *sqlStateErr) SQLState() string { return e.Code }

func TestSanitizesSQLStateErrors(t *testing.T) {
	pe := &sqlStateErr{
		Severity: "ERROR", Code: "23505",
		Message:        `duplicate key value violates unique constraint "users_email_key"`,
		Detail:         "Key (email)=(bob@example.com) already exists.",
		Hint:           "hint-value-xyz",
		Where:          "where-value-xyz",
		ConstraintName: "users_email_key",
	}
	err := fmt.Errorf("create user: %w", pe)
	m, line := logOne(t, func(l *slog.Logger) { l.Error("x", "err", err, "wrapped", struct{ Err error }{pe}) })
	for _, leak := range []string{"bob", "already exists", "hint-value", "where-value"} {
		if strings.Contains(line, leak) {
			t.Errorf("SQLState error leaked %q: %s", leak, line)
		}
	}
	want := `create user: ERROR: duplicate key value violates unique constraint "users_email_key" (SQLSTATE 23505)`
	if m["err"] != want {
		t.Errorf("SQLState error = %q, want %q", m["err"], want)
	}
	pe.Message = "invalid input for alice@example.com"
	_, line = logOne(t, func(l *slog.Logger) { l.Error("x", "err", pe) })
	if strings.Contains(line, "alice@") || !strings.Contains(line, "SQLSTATE 23505") {
		t.Errorf("SQLState message not masked: %s", line)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestErrKind(t *testing.T) {
	wrapURL := func(err error) error {
		return fmt.Errorf("ctx: %w", &url.Error{Op: "Post", URL: "http://mediamtx:8889/p/" + mediaHex + "/whep", Err: err})
	}
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{context.Canceled, "canceled"},
		{wrapURL(context.Canceled), "canceled"},
		{context.DeadlineExceeded, "timeout"},
		{wrapURL(context.DeadlineExceeded), "timeout"},
		{os.ErrDeadlineExceeded, "timeout"},
		{&net.OpError{Op: "read", Net: "tcp", Err: timeoutErr{}}, "timeout"},
		{wrapURL(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), "conn_refused"},
		{&net.OpError{Op: "read", Net: "tcp", Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}}, "conn_reset"},
		{syscall.EPIPE, "conn_reset"},
		{wrapURL(&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "mediamtx", IsNotFound: true}}), "dns"},
		{wrapURL(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), "tls"},
		{wrapURL(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), "tls"},
		{x509.HostnameError{Certificate: &x509.Certificate{}, Host: "mediamtx"}, "tls"},
		{tls.AlertError(42), "tls"},
		{io.EOF, "eof"},
		{wrapURL(io.ErrUnexpectedEOF), "eof"},
		{errors.New("boom"), "other"},
		// Windows reports WSA errno values instead of the POSIX constants.
		{&net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connectex", Err: syscall.Errno(10061)}}, "conn_refused"},
		{&os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10054)}, "conn_reset"},
		{&os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10053)}, "conn_reset"},
	}
	for i, c := range cases {
		if got := ErrKind(c.err); got != c.want {
			t.Errorf("case %d ErrKind(%v) = %q, want %q", i, c.err, got, c.want)
		}
	}
}

func TestRedactingLoggerAsDefault(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var buf bytes.Buffer
	slog.SetDefault(NewRedactingLogger(&buf, slog.LevelInfo))
	slog.Info("x", "peer", "203.0.113.7", "token", secret)
	log.Printf("legacy path /s/abc123def456 from 198.51.100.4")
	out := buf.String()
	for _, leak := range []string{"203.0.113.7", "abc123def456", "198.51.100.4", secret} {
		if strings.Contains(out, leak) {
			t.Errorf("default logger leaked %q: %s", leak, out)
		}
	}
	if strings.Count(out, "\n") != 2 {
		t.Errorf("expected two JSON lines from slog and log: %s", out)
	}
}

func TestMasksPIIInsideURLComponents(t *testing.T) {
	raw := "https://app.example/cb/p/" + mediaHex + "?email=bob@example.com&next=/s/abc123def456&ip=fd00::1&redirect=" +
		url.QueryEscape(withUserinfo("https", "user", "host.example/x")) + "#/s/frag123token"
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ue := &url.Error{Op: "Get", URL: raw, Err: io.ErrUnexpectedEOF}
	_, line := logOne(t, func(l *slog.Logger) { l.Info("x", "url", u, "url_val", *u, "err", ue) })
	for _, leak := range []string{"bob", "abc123def456", "fd00", secret, "frag123token", mediaHex} {
		if strings.Contains(line, leak) {
			t.Errorf("URL component leaked %q: %s", leak, line)
		}
	}
	if !strings.Contains(line, "app.example") {
		t.Errorf("URL host lost: %s", line)
	}
}

func TestCredentialPatternsWinOverPIIPatterns(t *testing.T) {
	for _, s := range []string{
		"auth Bearer abc/s/def/ghi",
		"auth Bearer x/p/" + mediaHex + "/rest",
		"auth Bearer y.local/rest",
		"auth Bearer 203.0.113.7/rest",
		"q token=bob@example.com/rest",
	} {
		got := MaskString(s)
		for _, leak := range []string{"abc", "def", "ghi", "rest", mediaHex, "y.local", "bob", "203.0.113"} {
			if strings.Contains(got, leak) {
				t.Errorf("credential partially leaked %q in %q -> %q", leak, s, got)
			}
		}
	}
}

func TestSanitizesEveryErrorInTree(t *testing.T) {
	mk := func(hex, csrf string) error {
		return &url.Error{Op: "Delete", URL: "http://mediamtx:8889/p/" + hex + "/whep/x?csrf=" + csrf, Err: syscall.ECONNREFUSED}
	}
	pe := &sqlStateErr{Severity: "ERROR", Code: "23505", Message: "duplicate key", Detail: "Key (email)=(carol@example.com) already exists."}
	hexB := "fedcba9876543210fedcba9876543210"
	err := fmt.Errorf("sweep: %w", errors.Join(mk(mediaHex, "csrf-one-"+secret), fmt.Errorf("kick: %w", mk(hexB, "csrf-two-"+secret)), fmt.Errorf("db: %w", pe)))
	m, line := logOne(t, func(l *slog.Logger) { l.Warn("x", "err", err) })
	for _, leak := range []string{mediaHex, hexB, "csrf-one", "csrf-two", secret, "carol", "already exists"} {
		if strings.Contains(line, leak) {
			t.Errorf("error tree leaked %q: %s", leak, line)
		}
	}
	got, _ := m["err"].(string)
	for _, want := range []string{"sweep: Delete", "kick: Delete", "db: ERROR: duplicate key (SQLSTATE 23505)"} {
		if !strings.Contains(got, want) {
			t.Errorf("error tree lost %q: %q", want, got)
		}
	}
}

func TestMasksOpaqueURLsAndPlusEncodedValues(t *testing.T) {
	for _, raw := range []string{
		"mailto:bob%40example.com",
		"mailto:bob%zz@example.com",
		"https://app.example/cb?email=bob+tag@example.com&page=2",
		"https://app.example/cb?bob+tag@example.com=1",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, line := logOne(t, func(l *slog.Logger) {
			l.Info("x", "url", u, "err", &url.Error{Op: "Get", URL: raw, Err: io.EOF})
		})
		if strings.Contains(line, "bob") || strings.Contains(line, "tag") {
			t.Errorf("%s leaked: %s", raw, line)
		}
	}
}

// cyclicErr unwraps into a *url.Error that wraps it again; Error() stays finite.
type cyclicErr struct{ next error }

func (e *cyclicErr) Error() string { return "cycle" }
func (e *cyclicErr) Unwrap() error { return e.next }

func TestCyclicErrorGraphTerminates(t *testing.T) {
	c := &cyclicErr{}
	c.next = &url.Error{Op: "Get", URL: "http://mediamtx:8889/p/" + mediaHex, Err: c}
	_, line := logOne(t, func(l *slog.Logger) { l.Warn("x", "err", c, "url_err", c.next) })
	if strings.Contains(line, mediaHex) {
		t.Fatalf("cyclic error leaked: %s", line)
	}
}
