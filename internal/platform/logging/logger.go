// Package logging provides the slog JSON logger with secret redaction used by every v2 process.
package logging

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"reflect"
	"regexp"
	"strings"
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

var valuePatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	// scheme://user:pass@host or scheme://user@host
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@?#]+@`), "${1}" + Redacted + "@"},
	{regexp.MustCompile(`(?i)\brtsps?://[^\s/?#]+[^\s]*`), Redacted},
	{regexp.MustCompile(`\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2}\b`), Redacted},
	{regexp.MustCompile(`(?i)\b(?:[0-9][a-z0-9]{14}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b`), Redacted},
	// Header lines or key=value forms such as "Cookie: a=b", "Cookie=a=b", "Webhook-Signature=t=1,v1=abc".
	{regexp.MustCompile(`(?i)\b((?:set-)?cookie|authorization|proxy-authorization|[a-z0-9-]*signature|x-op-csrf)(\s*[:=]\s*)[^\r\n]+`), "${1}${2}" + Redacted},
	// Authorization schemes.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*`), "${1} " + Redacted},
	// JSON-ish "token": "value".
	{regexp.MustCompile(`(?i)("[a-z0-9_\-]*(?:` + secretNames + `|cookie|authorization)"\s*:\s*)"(?:[^"\\]|\\.)*"`), `${1}"` + Redacted + `"`},
	// Query or key=value pairs.
	{regexp.MustCompile(`(?i)\b([a-z0-9_\-]*(?:` + secretNames + `)|sig)=([^&\s"';,]+)`), "${1}=" + Redacted},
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
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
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
		return MaskString(t.Error())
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
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if IsSensitiveKey(k) || strings.EqualFold(k, "sig") {
				q[k] = []string{Redacted}
			}
		}
		u.RawQuery = q.Encode()
	}
	return MaskString(u.String())
}
