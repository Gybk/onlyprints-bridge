package lan

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

var (
	vendorPattern = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
	modelPattern  = regexp.MustCompile(`^[A-Za-z0-9 ._+()-]{0,80}$`)
)

// RESTConfig is the common local configuration of REST telemetry adapters.
type RESTConfig struct {
	LocalRef, Vendor, Model, BaseURL, APIKey string
	ShowTaskName                             bool
}

// REST is a telemetry-only, fail-closed base for local REST printer APIs:
// no video, no actions, no redirects, LAN-only dialing and secret-free errors.
type REST struct {
	ref, vendor, model, base, key, kind string
	show                                bool
	client                              *http.Client
	secrets                             []string
}

// NewREST validates c; kind names the adapter in String() ("moonraker", ...).
func NewREST(kind, defaultVendor string, c RESTConfig) (*REST, error) {
	if c.Vendor == "" {
		c.Vendor = defaultVendor
	}
	base, err := ParseBaseURL(c.BaseURL)
	if err != nil || !bridgev1.ValidRef(c.LocalRef) || !vendorPattern.MatchString(c.Vendor) || !modelPattern.MatchString(c.Model) ||
		strings.ContainsAny(c.APIKey, "\r\n") || len(c.APIKey) > 256 {
		return nil, errors.New(kind + ": invalid local configuration")
	}
	r := &REST{ref: c.LocalRef, vendor: c.Vendor, model: c.Model, base: base, key: c.APIKey, kind: kind, show: c.ShowTaskName, client: HTTPClient()}
	r.secrets = lanSecrets(c.APIKey, base)
	for _, s := range []string{c.LocalRef, c.Model} {
		if ContainsSecret(s, r.secrets...) {
			return nil, errors.New(kind + ": sensitive printer reference")
		}
	}
	return r, nil
}

// lanSecrets lists what must never appear in published text: the key, the base
// URL and the host when it is an IP literal (LAN addresses are private).
func lanSecrets(apiKey, base string) []string {
	_, rest, _ := strings.Cut(base, "://")
	hostport, _, _ := strings.Cut(rest, "/")
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	out := []string{apiKey, base}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		out = append(out, strings.Trim(host, "[]"))
	}
	return out
}

func (r *REST) LocalRef() string       { return r.ref }
func (r *REST) Vendor() string         { return r.vendor }
func (r *REST) Model() string          { return r.model }
func (r *REST) Capabilities() []string { return []string{"telemetry"} }

// String and LogValue never print the base URL or API key.
func (r *REST) String() string       { return r.kind + "(" + r.ref + ")" }
func (r *REST) LogValue() slog.Value { return slog.StringValue(r.String()) }
func (r *REST) ShowTaskName() bool   { return r.show }

// VideoSource: REST adapters carry no video; pair them with a camera via hybrid.
func (r *REST) VideoSource(context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{}, adapter.ErrUnsupported
}

// ExecuteAction is fail-closed: no G-code, macros, pause/cancel or light control.
func (r *REST) ExecuteAction(context.Context, adapter.ActionRequest) (*adapter.ActionResult, error) {
	return &adapter.ActionResult{Status: "rejected", Code: "action_not_allowed"}, nil
}

// Get fetches base+path with the X-Api-Key header and bounded JSON decoding.
func (r *REST) Get(ctx context.Context, path string, out any) (int, error) {
	return GetJSON(ctx, r.client, r.base+path, r.key, out)
}

// GetBytes fetches base+path with the X-Api-Key header and a hard byte cap.
func (r *REST) GetBytes(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	return GetBytes(ctx, r.client, r.base+path, r.key, maxBytes)
}

// Finish fills the reference, redacts local secrets from free text and applies the egress whitelist.
func (r *REST) Finish(t *bridgev1.TelemetryV1) *bridgev1.TelemetryV1 {
	t.SchemaVersion, t.LocalRef = bridgev1.TelemetrySchemaVersion, r.ref
	t.TaskName = Redact(t.TaskName, r.secrets...)
	t.Sanitize(r.show)
	return t
}

// BaseName strips directories from a printer-provided file path.
func BaseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return p
}
