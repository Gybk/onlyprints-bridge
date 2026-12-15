// Package bridgev1 defines the wire messages and RFC 9266 TLS 1.3 channel-bound
// authentication transcripts shared between onlyprints-control and onlyprints-bridge.
package bridgev1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

const (
	// ProtocolVersion is the wire version of the Bridge WSS protocol.
	ProtocolVersion uint16 = 1

	// TelemetrySchemaVersion is the wire schema version of TelemetryV1.
	TelemetrySchemaVersion uint16 = 1

	// HandshakeMaxFrameBytes bounds every frame read during handshake.
	HandshakeMaxFrameBytes = 64 << 10
	// RuntimeMaxFrameBytes bounds every frame read after handshake.
	RuntimeMaxFrameBytes = 16 << 10
)

// Application-level WebSocket close codes for Bridge sessions (4000-4999).
const (
	CloseUnauthorized uint16 = 4401
	CloseForbidden    uint16 = 4403
	CloseSuperseded   uint16 = 4409
)

// Wire message types.
const (
	TypeHello         = "hello"
	TypeAuth          = "auth"
	TypeAuthOK        = "auth_ok"
	TypeHeartbeat     = "heartbeat"
	TypeHeartbeatAck  = "heartbeat_ack"
	TypeCommand       = "command"
	TypeCommandResult = "command_result"
	TypeTelemetry     = "telemetry"
	TypeModelChunk    = "model_chunk"
	TypeModelClear    = "model_clear"
	TypePrinters      = "printers"
)

// FrameHeader peeks only the message type before strict typed decoding.
type FrameHeader struct {
	Type string `json:"type"`
}

// HelloMessage is sent by the server immediately after the TLS 1.3 WebSocket upgrade.
type HelloMessage struct {
	Type          string    `json:"type"`
	V             uint16    `json:"v"`
	SessionID     uuid.UUID `json:"session_id"`
	ServerNonce   []byte    `json:"server_nonce"`
	ServerTime    int64     `json:"server_time"`
	KeysetVersion uint64    `json:"keyset_version"`
}

// AuthMessage is sent by the Bridge in response to HelloMessage.
type AuthMessage struct {
	Type            string    `json:"type"`
	DeviceID        uuid.UUID `json:"device_id"`
	ProtocolVersion uint16    `json:"protocol_version"`
	ClientNonce     []byte    `json:"client_nonce"`
	Alg             string    `json:"alg"`
	BridgeVersion   string    `json:"bridge_version"`
	KeysetVersion   uint64    `json:"keyset_version,omitempty"`
	SigC            []byte    `json:"sig_c"`
}

// AuthOKMessage completes mutual authentication from the server to the Bridge.
type AuthOKMessage struct {
	Type             string                 `json:"type"`
	ConnectionEpoch  uint64                 `json:"connection_epoch"`
	SessionExpiresAt int64                  `json:"session_expires_at"`
	ServerTime       int64                  `json:"server_time"`
	ServerKeyset     *crypto.SignedEnvelope `json:"server_keyset,omitempty"`
	SigS             []byte                 `json:"sig_s"`
}

// HeartbeatMessage is sent periodically by the Bridge after handshake.
type HeartbeatMessage struct {
	Type   string `json:"type"`
	SentAt int64  `json:"sent_at"`
}

// HeartbeatAckMessage is the server's reply to HeartbeatMessage.
type HeartbeatAckMessage struct {
	Type       string `json:"type"`
	ServerTime int64  `json:"server_time"`
}

// CommandMessage delivers a signed command envelope from Control Plane to Bridge.
type CommandMessage struct {
	Type     string                 `json:"type"`
	Envelope *crypto.SignedEnvelope `json:"envelope"`
}

// CommandResultMessage returns a device-signed command execution result from Bridge to Control Plane.
type CommandResultMessage struct {
	Type     string                 `json:"type"`
	Envelope *crypto.SignedEnvelope `json:"envelope"`
}

// TelemetryMessage wraps a strict TelemetryV1 snapshot on the wire.
type TelemetryMessage struct {
	Type      string      `json:"type"`
	Telemetry TelemetryV1 `json:"telemetry"`
}

// TelemetryV1 is the strict egress whitelist for printer telemetry (§7.1, parity with app/telemetry.py).
// Local network addresses, serial numbers, access codes, RTSPS URLs, and HA tokens MUST NEVER appear here.
type TelemetryV1 struct {
	SchemaVersion uint16   `json:"schema_version"`
	LocalRef      string   `json:"local_ref"`
	Online        bool     `json:"online"`
	Status        string   `json:"status"`
	Stage         string   `json:"stage,omitempty"`
	Progress      *int     `json:"progress,omitempty"`
	Layer         *int     `json:"layer,omitempty"`
	TotalLayers   *int     `json:"total_layers,omitempty"`
	RemainingMin  *int     `json:"remaining_min,omitempty"`
	ElapsedMin    *int     `json:"elapsed_min,omitempty"`
	NozzleTemp    *float64 `json:"nozzle_temp,omitempty"`
	NozzleTarget  *float64 `json:"nozzle_target,omitempty"`
	BedTemp       *float64 `json:"bed_temp,omitempty"`
	BedTarget     *float64 `json:"bed_target,omitempty"`
	ChamberTemp   *float64 `json:"chamber_temp,omitempty"`
	ChamberTarget *float64 `json:"chamber_target,omitempty"`
	WeightG       *int     `json:"weight_g,omitempty"`
	// Opt-in display metadata (omitted unless explicitly enabled).
	PrinterName string `json:"printer_name,omitempty"`
	TaskName    string `json:"task_name,omitempty"`
	Filament    string `json:"filament,omitempty"`
}

const maxJSONDepth = 32

// DecodeStrict parses a single JSON value into dst, rejecting unknown fields,
// duplicate (case-folded) object keys, excessive nesting, and trailing data.
func DecodeStrict(data []byte, dst any) error {
	if err := checkSingleValueNoDuplicates(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("bridgev1: trailing data after JSON value")
	}
	return nil
}

// PeekType extracts the "type" string from a JSON object frame after validating
// single-value / no-duplicate-key JSON structure.
func PeekType(data []byte) (string, error) {
	if err := checkSingleValueNoDuplicates(data); err != nil {
		return "", err
	}
	var h FrameHeader
	if err := json.Unmarshal(data, &h); err != nil {
		return "", err
	}
	if h.Type == "" {
		return "", errors.New("bridgev1: missing frame type")
	}
	return h.Type, nil
}

func checkSingleValueNoDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSON(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("bridgev1: trailing data after JSON value")
	}
	return nil
}

func walkJSON(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxJSONDepth {
		return fmt.Errorf("bridgev1: JSON nesting exceeds %d levels", maxJSONDepth)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("bridgev1: non-string object key")
			}
			folded := foldKey(key)
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("bridgev1: duplicate object key %q", key)
			}
			seen[folded] = struct{}{}
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("bridgev1: unexpected delimiter %q", delim)
	}
	_, err = dec.Token()
	return err
}

func foldKey(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		out = append(out, m)
	}
	return string(out)
}
