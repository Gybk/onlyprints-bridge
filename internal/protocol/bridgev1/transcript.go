package bridgev1

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

const (
	// TLSExporterLabel is the RFC 9266 tls-exporter channel binding label.
	TLSExporterLabel = "EXPORTER-Channel-Binding"
	// TLSExporterLen is the channel binding length in bytes (256-bit).
	TLSExporterLen = 32
	// NonceLen is the length in bytes of client and server handshake nonces.
	NonceLen = 32

	uuidByteLen         = 16
	maxServerHostLen    = 253
	maxBridgeVersionLen = 128
)

var (
	// ErrTLS13Required is returned when a connection is missing TLS or uses < TLS 1.3.
	ErrTLS13Required = errors.New("bridgev1: TLS 1.3 connection state required")
	// ErrInvalidTranscriptInput is returned when handshake transcript inputs fail structural validation.
	ErrInvalidTranscriptInput = errors.New("bridgev1: invalid transcript input")
)

// ExportTLSChannelBinding derives the 32-byte RFC 9266 tls-exporter channel binding
// for an established TLS 1.3 connection.
func ExportTLSChannelBinding(cs *tls.ConnectionState) ([]byte, error) {
	if cs == nil || !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 {
		return nil, ErrTLS13Required
	}
	out, err := cs.ExportKeyingMaterial(TLSExporterLabel, nil, TLSExporterLen)
	if err != nil {
		return nil, fmt.Errorf("bridgev1: export TLS channel binding: %w", err)
	}
	if len(out) != TLSExporterLen {
		return nil, fmt.Errorf("bridgev1: unexpected TLS exporter length %d", len(out))
	}
	return out, nil
}

// ClientAuthTranscript builds the domain-separated byte string signed by the Bridge (sig_c):
// DST(bridge-auth/client) || 0x00 || L(tls_exporter) || L(session_id) || L(server_nonce) ||
// L(client_nonce) || L(device_id) || u16(protocol_version) || L(server_host) || L(bridge_version).
func ClientAuthTranscript(
	tlsExporter, sessionID, serverNonce, clientNonce, deviceID []byte,
	protoVersion uint16,
	serverHost, bridgeVersion string,
) ([]byte, error) {
	if err := validateCommonTranscriptInputs(tlsExporter, sessionID, serverNonce, clientNonce, deviceID, protoVersion); err != nil {
		return nil, err
	}
	if serverHost == "" || len(serverHost) > maxServerHostLen {
		return nil, fmt.Errorf("%w: serverHost length %d", ErrInvalidTranscriptInput, len(serverHost))
	}
	if bridgeVersion == "" || len(bridgeVersion) > maxBridgeVersionLen {
		return nil, fmt.Errorf("%w: bridgeVersion length %d", ErrInvalidTranscriptInput, len(bridgeVersion))
	}

	head, err := crypto.LengthPrefixed(
		tlsExporter,
		sessionID,
		serverNonce,
		clientNonce,
		deviceID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTranscriptInput, err)
	}
	tail, err := crypto.LengthPrefixed(
		[]byte(serverHost),
		[]byte(bridgeVersion),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTranscriptInput, err)
	}

	body := make([]byte, 0, len(head)+2+len(tail))
	body = append(body, head...)
	body = binary.BigEndian.AppendUint16(body, protoVersion)
	body = append(body, tail...)
	return crypto.DomainMessage(crypto.DSTBridgeAuthClient, body), nil
}

// ServerAuthTranscript builds the domain-separated byte string signed by the Control Plane (sig_s):
// DST(bridge-auth/server) || 0x00 || L(tls_exporter) || L(session_id) || L(client_nonce) ||
// L(server_nonce) || L(device_id) || u16(protocol_version) || u64(connection_epoch) ||
// u64(server_time) || u64(session_expires_at).
func ServerAuthTranscript(
	tlsExporter, sessionID, clientNonce, serverNonce, deviceID []byte,
	protoVersion uint16,
	connEpoch uint64,
	serverTimeMs, sessionExpiresMs int64,
) ([]byte, error) {
	if err := validateCommonTranscriptInputs(tlsExporter, sessionID, serverNonce, clientNonce, deviceID, protoVersion); err != nil {
		return nil, err
	}
	if serverTimeMs <= 0 || sessionExpiresMs <= serverTimeMs {
		return nil, fmt.Errorf("%w: invalid session timestamps", ErrInvalidTranscriptInput)
	}

	head, err := crypto.LengthPrefixed(
		tlsExporter,
		sessionID,
		clientNonce,
		serverNonce,
		deviceID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTranscriptInput, err)
	}

	body := make([]byte, 0, len(head)+2+8+8+8)
	body = append(body, head...)
	body = binary.BigEndian.AppendUint16(body, protoVersion)
	body = binary.BigEndian.AppendUint64(body, connEpoch)
	body = binary.BigEndian.AppendUint64(body, uint64(serverTimeMs))
	body = binary.BigEndian.AppendUint64(body, uint64(sessionExpiresMs))
	return crypto.DomainMessage(crypto.DSTBridgeAuthServer, body), nil
}

func validateCommonTranscriptInputs(tlsExporter, sessionID, serverNonce, clientNonce, deviceID []byte, protoVersion uint16) error {
	switch {
	case len(tlsExporter) != TLSExporterLen:
		return fmt.Errorf("%w: tlsExporter length %d", ErrInvalidTranscriptInput, len(tlsExporter))
	case len(sessionID) != uuidByteLen:
		return fmt.Errorf("%w: sessionID length %d", ErrInvalidTranscriptInput, len(sessionID))
	case len(serverNonce) != NonceLen:
		return fmt.Errorf("%w: serverNonce length %d", ErrInvalidTranscriptInput, len(serverNonce))
	case len(clientNonce) != NonceLen:
		return fmt.Errorf("%w: clientNonce length %d", ErrInvalidTranscriptInput, len(clientNonce))
	case len(deviceID) != uuidByteLen:
		return fmt.Errorf("%w: deviceID length %d", ErrInvalidTranscriptInput, len(deviceID))
	case protoVersion == 0:
		return fmt.Errorf("%w: protoVersion must be non-zero", ErrInvalidTranscriptInput)
	default:
		return nil
	}
}
