package bridgev1

import (
	"errors"
	"regexp"
	"slices"
)

// MaxPrinters bounds one printers sync frame.
const MaxPrinters = 16

// PrinterInfo is the strict egress whitelist describing one local printer to the
// Control Plane. Addresses, serial numbers, access codes, API keys and URLs MUST NEVER appear here.
type PrinterInfo struct {
	LocalRef     string   `json:"local_ref"`
	Vendor       string   `json:"vendor"`
	Model        string   `json:"model"`
	AdapterType  string   `json:"adapter_type"`
	Name         string   `json:"name"`
	Capabilities []string `json:"capabilities"`
}

// PrintersMessage announces the Bridge's configured printers after each authenticated connect.
type PrintersMessage struct {
	Type     string        `json:"type"`
	Printers []PrinterInfo `json:"printers"`
}

var (
	// ErrInvalidPrinters rejects a printers frame that does not match the whitelist.
	ErrInvalidPrinters = errors.New("bridgev1: invalid printers")

	vendorPattern = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)

	adapterTypes = []string{"bambu_direct", "bambu_ha", "moonraker", "prusalink", "octoprint", "rtspgeneric", "go2rtc", "hybrid", "fake"}
	printerCaps  = []string{"camera", "telemetry", "blink"}
)

// ValidatePrinters checks the cap, references, vendors, adapter types and
// capabilities, and returns sanitized copies (display text stripped of
// addresses, serial-like tokens and control characters; capabilities sorted and deduplicated).
func ValidatePrinters(printers []PrinterInfo) ([]PrinterInfo, error) {
	if len(printers) > MaxPrinters {
		return nil, ErrInvalidPrinters
	}
	seen := make(map[string]bool, len(printers))
	out := make([]PrinterInfo, 0, len(printers))
	for _, p := range printers {
		if !ValidRef(p.LocalRef) || seen[p.LocalRef] || !vendorPattern.MatchString(p.Vendor) || !slices.Contains(adapterTypes, p.AdapterType) {
			return nil, ErrInvalidPrinters
		}
		seen[p.LocalRef] = true
		caps := make([]string, 0, len(p.Capabilities))
		for _, c := range p.Capabilities {
			if !slices.Contains(printerCaps, c) {
				return nil, ErrInvalidPrinters
			}
			caps = append(caps, c)
		}
		slices.Sort(caps)
		p.Capabilities = slices.Compact(caps)
		p.Model = SanitizeText(p.Model)
		p.Name = SanitizeText(p.Name)
		if p.Name == "" {
			p.Name = p.Model
		}
		if p.Name == "" {
			p.Name = p.LocalRef
		}
		out = append(out, p)
	}
	return out, nil
}

// DecodePrinters strictly decodes and validates a printers frame.
func DecodePrinters(raw []byte) ([]PrinterInfo, error) {
	var msg PrintersMessage
	if typ, err := PeekType(raw); err != nil || typ != TypePrinters || DecodeStrict(raw, &msg) != nil {
		return nil, ErrInvalidPrinters
	}
	return ValidatePrinters(msg.Printers)
}
