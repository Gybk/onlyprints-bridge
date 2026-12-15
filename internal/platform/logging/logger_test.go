package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var secret = strings.Repeat("x", 24)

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
	if !strings.Contains(line, "text/html") || !strings.Contains(line, "printer.local") || !strings.Contains(line, `"region":"eu"`) {
		t.Fatalf("benign data lost: %s", line)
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
