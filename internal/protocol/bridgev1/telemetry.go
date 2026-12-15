package bridgev1

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

var (
	sensitiveSuffix = regexp.MustCompile(`(?i)(?:token|secret|access[_ -]?code|authorization|cookie|bearer)\b.*`)
	ipLiteral       = regexp.MustCompile(`(?i)(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9a-f]{0,4}:){2,8}[0-9a-f]{0,4}`)
	private         = regexp.MustCompile(`(?i)(?:\S*[/\\@]\S*|\b(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d+){2}\b|[0-9][a-z0-9]{14}|(?:\+?\d[\s.()\-]*){7,}|[a-z0-9_-]{24,})`)
	ref             = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	stage           = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)
)

func ValidRef(s string) bool {
	return ref.MatchString(s) && !private.MatchString(s) && !sensitiveSuffix.MatchString(s)
}
func Display(s string) string { return SanitizeText(s) }

// SanitizeText strips sensitive display data before truncation.
func SanitizeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, norm.NFKC.String(s))
	fields := strings.Fields(sensitiveSuffix.ReplaceAllString(s, " "))
	for i, field := range fields {
		// Remove the entire field, including brackets, ports, zones and URL credentials.
		for _, candidate := range ipLiteral.FindAllString(field, -1) {
			if !strings.HasPrefix(candidate, "::") {
				candidate = strings.TrimPrefix(candidate, ":")
			}
			_, err := netip.ParseAddr(candidate)
			// A colon may delimit the message or belong to a compressed IPv6 suffix.
			for err != nil && strings.HasSuffix(candidate, ":") {
				candidate = strings.TrimSuffix(candidate, ":")
				_, err = netip.ParseAddr(candidate)
			}
			if err == nil {
				fields[i] = ""
				break
			}
		}
	}
	s = strings.Join(fields, " ")
	r := []rune(strings.Join(strings.Fields(private.ReplaceAllString(s, " ")), " "))
	return string(r[:min(len(r), 64)])
}

func (t *TelemetryV1) Sanitize(show bool) {
	switch t.Status {
	case "running", "prepare", "printing", "pause", "paused", "finish", "finished", "idle", "failed", "offline":
	default:
		t.Status = "unknown"
	}
	if !stage.MatchString(t.Stage) || Display(t.Stage) != t.Stage {
		t.Stage = ""
	}
	for _, s := range []*string{&t.PrinterName, &t.TaskName, &t.Filament} {
		if show {
			*s = Display(*s)
		} else {
			*s = ""
		}
	}
}

func DecodeTelemetry(raw []byte) (TelemetryV1, error) {
	var msg TelemetryMessage
	if typ, err := PeekType(raw); err != nil ||
		typ != TypeTelemetry ||
		DecodeStrict(raw, &msg) != nil ||
		msg.Telemetry.SchemaVersion != TelemetrySchemaVersion ||
		!ValidRef(msg.Telemetry.LocalRef) {
		return TelemetryV1{}, errors.New("invalid telemetry")
	}
	msg.Telemetry.Sanitize(true)
	return msg.Telemetry, nil
}
