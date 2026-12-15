package bridgev1

import (
	"encoding/json"

	"github.com/google/uuid"
)

type CommandResult struct {
	V          uint16    `json:"v"`
	CommandID  uuid.UUID `json:"command_id"`
	DeviceID   uuid.UUID `json:"device_id"`
	ChannelID  uuid.UUID `json:"channel_id"`
	Status     string    `json:"status"`
	Code       string    `json:"code"`
	PriorState string    `json:"prior_state,omitempty"`
	Restored   bool      `json:"restored"`
}

const ActionBlink = "blink_chamber_light"

type BlinkPayload struct {
	V           uint16          `json:"v"`
	Action      string          `json:"action"`
	CommandID   uuid.UUID       `json:"command_id"`
	ChannelID   uuid.UUID       `json:"channel_id"`
	DeviceID    uuid.UUID       `json:"device_id"`
	PrinterRef  string          `json:"printer_ref"`
	Params      json.RawMessage `json:"params"`
	IssuedAtMs  int64           `json:"issued_at_ms"`
	ExpiresAtMs int64           `json:"expires_at_ms"`
}

type BlinkParams struct {
	Cycles int `json:"cycles"`
	StepMS int `json:"step_ms"`
}
