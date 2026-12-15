// Package logging provides the slog JSON logger with secret redaction used by every v2 process.
package logging

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"syscall"
)

// Redacted replaces every sensitive value.
const Redacted = "[REDACTED]"

const (
	maxSanitizeDepth = 8
	truncated        = "[TRUNCATED]"
	cycle            = "[CYCLE]"
)

// sensitiveMarkers match attribute keys after lower-casing and stripping '-', '_', '.' and spaces.
var sensitiveMarkers = []string{
	"authorization", "cookie", "signature", "token", "secret", "password", "passwd",
	"privatekey", "accesscode", "haurl", "rtspurl", "serialnumber", "jwt", "apikey", "csrf", "pepper", "sessionmac", "credential", "key",
}

// safeKeys are normalized keys that contain a marker but only carry public metadata.
var safeKeys = map[string]struct{}{"keysetversion": {}, "kid": {}, "keyid": {}}

const secretNames = `token|jwt|secret|password|passwd|access_code|api_?key|key|signature`

type valuePattern struct {
	re   *regexp.Regexp
	repl string
	// fn, when set, rewrites each match from its submatches instead of repl.
	fn func(m []string) string
	// hint, when set, must occur in the text for the pattern to run at all.
	hint string
}

// valuePatterns run in order: credential patterns first so a whole secret is
// redacted before PII patterns could split it, then PII and network data.
var valuePatterns = []valuePattern{
	// scheme://user:pass@host or scheme://user@host
	{re: regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@?#]+@`), repl: "${1}" + Redacted + "@", hint: "@"},
	{re: regexp.MustCompile(`(?i)\brtsps?://[^\s/?#]+[^\s]*`), repl: Redacted},
	// Header lines or key=value forms such as "Cookie: a=b", "Cookie=a=b", "Webhook-Signature=t=1,v1=abc".
	{re: regexp.MustCompile(`(?i)\b((?:set-)?cookie|authorization|proxy-authorization|[a-z0-9-]*signature|x-op-csrf)(\s*[:=]\s*)[^\r\n]+`), repl: "${1}${2}" + Redacted},
	// Authorization schemes.
	{re: regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*`), repl: "${1} " + Redacted},
	// JSON-ish "token": "value".
	{re: regexp.MustCompile(`(?i)("[a-z0-9_\-]*(?:` + secretNames + `|cookie|authorization)"\s*:\s*)"(?:[^"\\]|\\.)*"`), repl: `${1}"` + Redacted + `"`, hint: `"`},
	// Query or key=value pairs.
	{re: regexp.MustCompile(`(?i)\b([a-z0-9_\-]*(?:` + secretNames + `)|sig)=([^&\s"';,]+)`), repl: "${1}=" + Redacted, hint: "="},
	// Payment provider webhook and API secrets.
	{re: regexp.MustCompile(`\b(?:whsec|[rs]k_(?:live|test))_[A-Za-z0-9]+`), repl: Redacted, hint: "_"},
	{re: regexp.MustCompile(`(?i)\b(?:[0-9][a-z0-9]{14}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b`), repl: Redacted},
	{re: regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), repl: Redacted, hint: "@"},
	// IPv6 candidates: a maximal hex/colon run with at least two colons, optional
	// zone and brackets, not glued to a word; maskIPv6 validates it.
	{re: regexp.MustCompile(`(^|[^0-9A-Za-z_])(\[?)([0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?:%[0-9A-Za-z._~-]+)?)(\]?)([G-Zg-z_]?)`), fn: maskIPv6, hint: ":"},
	{re: regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`), fn: maskIPv4, hint: "."},
	{re: regexp.MustCompile(`\b[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9][A-Za-z0-9-]*)*\.local\b`), repl: Redacted, hint: ".local"},
	// Legacy share links /s/<token>; route placeholders such as /s/{id} stay.
	{re: regexp.MustCompile(`/s/[^/?#\s"'{}][^/?#\s"']*`), repl: "/s/" + Redacted, hint: "/s/"},
	// Hidden MediaMTX paths.
	{re: regexp.MustCompile(`\bp/[0-9a-f]{32}\b`), repl: "p/" + Redacted, hint: "p/"},
}

// maskIPv6 redacts a validated IPv6 address (keeping ::1 and ::), its brackets
// and zone; m = [all, prefix, "[", candidate, "]", glued word char].
func maskIPv6(m []string) string {
	prefix, open, cand, closing := m[1], m[2], m[3], m[4]
	if m[5] != "" {
		return m[0]
	}
	tail := ""
	addr, err := netip.ParseAddr(cand)
	if err != nil && closing == "" {
		trimmed := strings.TrimRight(cand, ".:")
		tail = cand[len(trimmed):]
		addr, err = netip.ParseAddr(trimmed)
	}
	if err != nil || !addr.Is6() || addr.WithZone("") == netip.IPv6Loopback() || addr.WithZone("") == netip.IPv6Unspecified() {
		return m[0]
	}
	if open != "" && closing != "" {
		return prefix + Redacted + tail
	}
	return prefix + open + Redacted + closing + tail
}

// maskIPv4 redacts every valid IPv4 address except 127.0.0.1 and 0.0.0.0.
func maskIPv4(m []string) string {
	if addr, err := netip.ParseAddr(m[0]); err != nil || m[0] == "127.0.0.1" || m[0] == "0.0.0.0" || !addr.Is4() {
		return m[0]
	}
	return Redacted
}

func (p valuePattern) apply(s string) string {
	if p.hint != "" && !strings.Contains(s, p.hint) {
		return s
	}
	if p.fn == nil {
		return p.re.ReplaceAllString(s, p.repl)
	}
	idx := p.re.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range idx {
		m := make([]string, len(loc)/2)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(p.fn(m))
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// NewRedactingLogger returns a JSON slog.Logger that redacts sensitive attribute
// values at any depth (groups, maps, slices, structs, LogValuers, errors, URLs)
// and masks credentials embedded in strings.
func NewRedactingLogger(w io.Writer, level slog.Level) *slog.Logger {
	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
	})
	return slog.New(&redactingHandler{inner: inner})
}

type redactingHandler struct {
	inner          slog.Handler
	sensitiveGroup bool
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, MaskString(r.Message), r.PC)
	attrs := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, sanitizeAttr(a, h.sensitiveGroup))
		return true
	})
	clean.AddAttrs(attrs...)
	return h.inner.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = sanitizeAttr(a, h.sensitiveGroup)
	}
	return &redactingHandler{
		inner:          h.inner.WithAttrs(clean),
		sensitiveGroup: h.sensitiveGroup,
	}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &redactingHandler{
		inner:          h.inner.WithGroup(name),
		sensitiveGroup: h.sensitiveGroup || IsSensitiveKey(name),
	}
}

func sanitizeAttr(a slog.Attr, sensitiveGroup bool) slog.Attr {
	if sensitiveGroup || IsSensitiveKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	s := sanitizer{visited: map[visitKey]struct{}{}}
	return slog.Attr{Key: a.Key, Value: s.value(a.Value, 0)}
}

// IsSensitiveKey reports whether an attribute, field or header name denotes a secret.
func IsSensitiveKey(key string) bool {
	k := strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', '.', ' ':
			return -1
		}
		return r
	}, strings.ToLower(key))
	if _, ok := safeKeys[k]; ok {
		return false
	}
	for _, m := range sensitiveMarkers {
		if strings.Contains(k, m) {
			return true
		}
	}
	return false
}

// MaskString replaces credentials embedded in free text.
func MaskString(s string) string {
	for _, p := range valuePatterns {
		s = p.apply(s)
	}
	return s
}

// sqlStateError matches database driver errors that expose SQLSTATE without
// importing the driver; their Detail, Hint and Where are never logged.
type sqlStateError interface {
	error
	SQLState() string
}

const maxErrorNodes = 64

// sanitizeError renders err with every database error in its tree reduced to
// severity, message and code, and every URL error with its URL redacted. The
// wrapping text is kept only where each raw inner text can be swapped out.
func sanitizeError(err error) string {
	budget := maxErrorNodes
	return sanitizeErrorTree(err, &budget)
}

// sanitizeErrorTree shares one node budget across nested URL errors, so a
// cyclic Unwrap graph terminates.
func sanitizeErrorTree(err error, budget *int) string {
	if *budget <= 0 {
		return truncated
	}
	full := err.Error()
	var raw, safe []string
	var walk func(e error)
	walk = func(e error) {
		if e == nil || *budget <= 0 {
			return
		}
		*budget--
		if se, ok := e.(sqlStateError); ok {
			raw, safe = append(raw, se.Error()), append(safe, safeSQLState(se))
			return
		}
		if ue, ok := e.(*url.Error); ok {
			raw, safe = append(raw, ue.Error()), append(safe, safeURLError(ue, budget))
			return
		}
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
		}
	}
	walk(err)
	for i, r := range raw {
		if r == "" || !strings.Contains(full, r) {
			return MaskString(strings.Join(safe, "\n"))
		}
		full = strings.ReplaceAll(full, r, safe[i])
	}
	return MaskString(full)
}

func safeSQLState(e sqlStateError) string {
	field := func(name string) string {
		rv := reflect.ValueOf(e)
		for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
			if rv.IsNil() {
				return ""
			}
			rv = rv.Elem()
		}
		if rv.Kind() != reflect.Struct {
			return ""
		}
		if f := rv.FieldByName(name); f.IsValid() && f.Kind() == reflect.String {
			return f.String()
		}
		return ""
	}
	code := "SQLSTATE " + e.SQLState()
	severity, message := field("Severity"), field("Message")
	if message == "" {
		return code
	}
	if severity == "" {
		return message + " (" + code + ")"
	}
	return severity + ": " + message + " (" + code + ")"
}

func safeURLError(ue *url.Error, budget *int) string {
	u := Redacted
	if parsed, err := url.Parse(ue.URL); err == nil {
		u = redactURL(*parsed)
	}
	inner := "<nil>"
	if ue.Err != nil {
		inner = sanitizeErrorTree(ue.Err, budget)
	}
	return fmt.Sprintf("%s %q: %s", ue.Op, u, inner)
}

// Winsock errno values reported by the Windows network stack instead of the
// POSIX constants; they lie outside every POSIX errno range, so matching them
// on all platforms cannot misclassify.
const (
	wsaECONNABORTED = syscall.Errno(10053)
	wsaECONNRESET   = syscall.Errno(10054)
	wsaECONNREFUSED = syscall.Errno(10061)
)

// ErrKind classifies err for logs as timeout, canceled, conn_refused,
// conn_reset, dns, tls, eof or other; nil yields "".
func ErrKind(err error) string {
	if err == nil {
		return ""
	}
	var (
		dnsErr     *net.DNSError
		recordErr  tls.RecordHeaderError
		alertErr   tls.AlertError
		verifyErr  *tls.CertificateVerificationError
		authErr    x509.UnknownAuthorityError
		hostErr    x509.HostnameError
		invalidErr x509.CertificateInvalidError
		netErr     net.Error
	)
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, wsaECONNREFUSED):
		return "conn_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE),
		errors.Is(err, wsaECONNRESET), errors.Is(err, wsaECONNABORTED):
		return "conn_reset"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &recordErr), errors.As(err, &alertErr), errors.As(err, &verifyErr),
		errors.As(err, &authErr), errors.As(err, &hostErr), errors.As(err, &invalidErr):
		return "tls"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	}
	return "other"
}

type visitKey struct {
	kind reflect.Kind
	ptr  uintptr
	len  int
}

type sanitizer struct {
	visited map[visitKey]struct{}
}

func (s *sanitizer) value(v slog.Value, depth int) slog.Value {
	switch v.Kind() {
	case slog.KindString:
		return slog.StringValue(MaskString(v.String()))
	case slog.KindLogValuer, slog.KindGroup, slog.KindAny:
		return slog.AnyValue(s.slogValue(v, depth))
	}
	return v
}

// slogValue converts a slog.Value into plain JSON-friendly data with bounded depth
// and cycle protection, without delegating to unbounded slog.Value.Resolve().
func (s *sanitizer) slogValue(v slog.Value, depth int) (out any) {
	if depth > maxSanitizeDepth {
		return truncated
	}
	defer func() {
		if recover() != nil {
			out = Redacted
		}
	}()
	switch v.Kind() {
	case slog.KindLogValuer:
		lv := v.LogValuer()
		if lv == nil {
			return nil
		}
		rv := reflect.ValueOf(lv)
		if rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return nil
			}
			key := visitKey{kind: reflect.Pointer, ptr: rv.Pointer()}
			if !s.enter(key) {
				return cycle
			}
			defer s.leave(key)
		}
		return s.slogValue(lv.LogValue(), depth+1)
	case slog.KindGroup:
		return s.attrs(v.Group(), depth)
	case slog.KindAny:
		return s.any(v.Any(), depth)
	case slog.KindString:
		return MaskString(v.String())
	}
	return v.Any()
}

func (s *sanitizer) attrs(as []slog.Attr, depth int) map[string]any {
	out := make(map[string]any, len(as))
	for _, a := range as {
		if IsSensitiveKey(a.Key) {
			out[a.Key] = Redacted
			continue
		}
		out[a.Key] = s.slogValue(a.Value, depth+1)
	}
	return out
}

// any sanitizes arbitrary values recursively with a depth bound and cycle detection.
func (s *sanitizer) any(x any, depth int) (out any) {
	if depth > maxSanitizeDepth {
		return truncated
	}
	if x == nil {
		return nil
	}
	rv := reflect.ValueOf(x)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func, reflect.Chan:
		if rv.IsNil() {
			return nil
		}
	}
	defer func() {
		if recover() != nil {
			out = Redacted
		}
	}()

	switch t := x.(type) {
	case string:
		return MaskString(t)
	case []byte:
		return fmt.Sprintf("[%d bytes]", len(t))
	case slog.Value:
		return s.slogValue(t, depth)
	case slog.Attr:
		return s.attrs([]slog.Attr{t}, depth)
	case []slog.Attr:
		return s.attrs(t, depth)
	case slog.LogValuer:
		return s.slogValue(slog.AnyValue(t), depth)
	case error:
		return sanitizeError(t)
	case *url.URL:
		return redactURL(*t)
	case url.URL:
		return redactURL(t)
	case encoding.TextMarshaler:
		b, err := t.MarshalText()
		if err != nil {
			return Redacted
		}
		return MaskString(string(b))
	case json.Marshaler:
		b, err := t.MarshalJSON()
		if err != nil {
			return Redacted
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var generic any
		if dec.Decode(&generic) != nil {
			return Redacted
		}
		return s.any(generic, depth)
	}
	return s.reflect(rv, depth)
}

func (s *sanitizer) reflect(rv reflect.Value, depth int) any {
	switch rv.Kind() {
	case reflect.String:
		return MaskString(rv.String())
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return rv.Interface()
	case reflect.Pointer:
		key := visitKey{kind: reflect.Pointer, ptr: rv.Pointer()}
		if !s.enter(key) {
			return cycle
		}
		defer s.leave(key)
		return s.any(rv.Elem().Interface(), depth+1)
	case reflect.Interface:
		return s.any(rv.Elem().Interface(), depth+1)
	case reflect.Map:
		key := visitKey{kind: reflect.Map, ptr: rv.Pointer()}
		if !s.enter(key) {
			return cycle
		}
		defer s.leave(key)
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k, known := mapKeyString(iter.Key())
			if !known || IsSensitiveKey(k) {
				out[k] = Redacted
				continue
			}
			out[k] = s.any(iter.Value().Interface(), depth+1)
		}
		return out
	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return fmt.Sprintf("[%d bytes]", rv.Len())
		}
		if rv.Kind() == reflect.Slice && rv.Len() > 0 {
			key := visitKey{kind: reflect.Slice, ptr: rv.Pointer(), len: rv.Len()}
			if !s.enter(key) {
				return cycle
			}
			defer s.leave(key)
		}
		out := make([]any, rv.Len())
		for i := range rv.Len() {
			out[i] = s.any(rv.Index(i).Interface(), depth+1)
		}
		return out
	case reflect.Struct:
		t := rv.Type()
		out := make(map[string]any, t.NumField())
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := f.Name
			if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == "-" {
				continue
			} else if tag != "" {
				name = tag
			}
			if IsSensitiveKey(name) || IsSensitiveKey(f.Name) {
				out[name] = Redacted
				continue
			}
			out[name] = s.any(rv.Field(i).Interface(), depth+1)
		}
		return out
	}
	return "[unsupported " + rv.Type().String() + "]"
}

func (s *sanitizer) enter(k visitKey) bool {
	if _, seen := s.visited[k]; seen {
		return false
	}
	s.visited[k] = struct{}{}
	return true
}

func (s *sanitizer) leave(k visitKey) { delete(s.visited, k) }

func mapKeyString(k reflect.Value) (string, bool) {
	for k.IsValid() && k.Kind() == reflect.Interface {
		if k.IsNil() {
			return "[nil]", false
		}
		k = k.Elem()
	}
	if !k.IsValid() {
		return "[invalid]", false
	}
	if k.Kind() == reflect.String {
		return k.String(), true
	}
	switch k.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Bool:
		return fmt.Sprint(k.Interface()), true
	}
	return "[" + k.Type().String() + "]", false
}

func redactURL(u url.URL) string {
	if u.Scheme == "rtsps" || u.Scheme == "rtsp" {
		return MaskString(u.Hostname()) + " " + Redacted
	}
	if u.User != nil {
		u.User = url.User(Redacted)
	}
	// Mask decoded components: encoding would otherwise hide '@', '/' and ':'
	// from the string patterns.
	if u.Opaque != "" {
		dec, err := url.PathUnescape(u.Opaque)
		if u.Opaque = MaskString(dec); err != nil || strings.Contains(u.Opaque, "%") {
			u.Opaque = Redacted
		}
	}
	u.Path, u.RawPath = MaskString(u.Path), ""
	u.Fragment, u.RawFragment = MaskString(u.Fragment), ""
	if u.RawQuery != "" {
		// Any match replaces the whole key or value: decoding ('+' as space)
		// can split a value so a pattern would only cover part of it.
		whole := func(s string) string {
			if MaskString(s) != s {
				return Redacted
			}
			return s
		}
		q := url.Values{}
		for k, vs := range u.Query() {
			if IsSensitiveKey(k) || strings.EqualFold(k, "sig") {
				q[whole(k)] = []string{Redacted}
				continue
			}
			for _, v := range vs {
				q.Add(whole(k), whole(v))
			}
		}
		u.RawQuery = q.Encode()
	}
	return MaskString(strings.ReplaceAll(u.String(), url.PathEscape(Redacted), Redacted))
}
