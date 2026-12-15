package bridgev1

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// CommandPayloadVersion is the current signed command schema version (CommandPayload.v).
const CommandPayloadVersion uint16 = 1

// Signed command actions.
const (
	ActionStreamStart = "stream.start"
	ActionStreamStop  = "stream.stop"
)

// MaxCommandTTL is the maximum lifetime of a signed command (§7.1, T6).
const MaxCommandTTL = 30 * time.Second

// ErrUnknownAction reports a signed command whose action is not compiled in.
var ErrUnknownAction = errors.New("bridgev1: unknown command action")

// CommandHeader is read only after the envelope signature has been verified.
type CommandHeader struct {
	V      uint16 `json:"v"`
	Action string `json:"action"`
}

// StreamStartPayload instructs a Bridge to publish one printer to MediaMTX.
// IngestToken is a 256-bit single-use secret valid for 45 s.
type StreamStartPayload struct {
	V              uint16    `json:"v"`
	Action         string    `json:"action"`
	CommandID      uuid.UUID `json:"command_id"`
	DeviceID       uuid.UUID `json:"device_id"`
	ChannelID      uuid.UUID `json:"channel_id"`
	StreamID       uuid.UUID `json:"stream_id"`
	PrinterRef     string    `json:"printer_ref"`
	Generation     int64     `json:"generation"`
	MediaPath      string    `json:"media_path"`
	IngestEndpoint string    `json:"ingest_endpoint"`
	IngestToken    string    `json:"ingest_token"`
	IssuedAtMs     int64     `json:"issued_at_ms"`
	ExpiresAtMs    int64     `json:"expires_at_ms"`
}

// StreamStopPayload instructs a Bridge to stop publishing a stream generation.
type StreamStopPayload struct {
	V           uint16    `json:"v"`
	Action      string    `json:"action"`
	CommandID   uuid.UUID `json:"command_id"`
	DeviceID    uuid.UUID `json:"device_id"`
	ChannelID   uuid.UUID `json:"channel_id"`
	StreamID    uuid.UUID `json:"stream_id"`
	Generation  int64     `json:"generation"`
	Reason      string    `json:"reason"`
	IssuedAtMs  int64     `json:"issued_at_ms"`
	ExpiresAtMs int64     `json:"expires_at_ms"`
}

// PeekCommandHeader reads v and action from an already verified payload.
func PeekCommandHeader(raw []byte) (CommandHeader, error) {
	var h CommandHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return CommandHeader{}, err
	}
	if h.V != CommandPayloadVersion {
		return CommandHeader{}, errors.New("bridgev1: unsupported command version")
	}
	switch h.Action {
	case ActionStreamStart, ActionStreamStop, ActionBlink:
		return h, nil
	}
	return CommandHeader{}, ErrUnknownAction
}
