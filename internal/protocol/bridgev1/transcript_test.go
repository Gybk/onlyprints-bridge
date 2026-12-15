package bridgev1

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

func TestExportTLSChannelBindingRejectsNonTLS13(t *testing.T) {
	if _, err := ExportTLSChannelBinding(nil); !errors.Is(err, ErrTLS13Required) {
		t.Fatalf("nil state: err = %v, want ErrTLS13Required", err)
	}
	if _, err := ExportTLSChannelBinding(&tls.ConnectionState{Version: tls.VersionTLS12, HandshakeComplete: true}); !errors.Is(err, ErrTLS13Required) {
		t.Fatalf("TLS 1.2 state: err = %v, want ErrTLS13Required", err)
	}
	if _, err := ExportTLSChannelBinding(&tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: false}); !errors.Is(err, ErrTLS13Required) {
		t.Fatalf("incomplete handshake: err = %v, want ErrTLS13Required", err)
	}
}

func TestTranscriptDomainSeparationAndLengthPrefixInjectivity(t *testing.T) {
	exporter := bytes.Repeat([]byte{0x11}, TLSExporterLen)
	sessID := uuid.Must(uuid.NewV7())
	devID := uuid.Must(uuid.NewV7())
	srvNonce := bytes.Repeat([]byte{0x22}, NonceLen)
	cliNonce := bytes.Repeat([]byte{0x33}, NonceLen)

	c1, err := ClientAuthTranscript(exporter, sessID[:], srvNonce, cliNonce, devID[:], ProtocolVersion, "a", "bc")
	if err != nil {
		t.Fatalf("ClientAuthTranscript(a, bc): %v", err)
	}
	c2, err := ClientAuthTranscript(exporter, sessID[:], srvNonce, cliNonce, devID[:], ProtocolVersion, "ab", "c")
	if err != nil {
		t.Fatalf("ClientAuthTranscript(ab, c): %v", err)
	}
	if bytes.Equal(c1, c2) {
		t.Fatal("length-prefixed transcript collided for (a,bc) vs (ab,c)")
	}
	if !bytes.HasPrefix(c1, append([]byte(crypto.DSTBridgeAuthClient), 0x00)) {
		t.Fatal("client transcript missing DSTBridgeAuthClient prefix")
	}

	s1, err := ServerAuthTranscript(exporter, sessID[:], cliNonce, srvNonce, devID[:], ProtocolVersion, 1, 1000, 2000)
	if err != nil {
		t.Fatalf("ServerAuthTranscript: %v", err)
	}
	if !bytes.HasPrefix(s1, append([]byte(crypto.DSTBridgeAuthServer), 0x00)) {
		t.Fatal("server transcript missing DSTBridgeAuthServer prefix")
	}
	if bytes.Equal(c1, s1) {
		t.Fatal("client and server transcripts must never match")
	}

	// Reject invalid lengths / timestamps.
	if _, err := ClientAuthTranscript(exporter[:16], sessID[:], srvNonce, cliNonce, devID[:], ProtocolVersion, "h", "v"); !errors.Is(err, ErrInvalidTranscriptInput) {
		t.Fatalf("short exporter: err = %v", err)
	}
	if _, err := ServerAuthTranscript(exporter, sessID[:], cliNonce, srvNonce, devID[:], ProtocolVersion, 1, 2000, 2000); !errors.Is(err, ErrInvalidTranscriptInput) {
		t.Fatalf("non-increasing sessionExpiresMs: err = %v", err)
	}
}

func TestDecodeStrictRejectsUnknownDuplicateAndTrailing(t *testing.T) {
	var hb HeartbeatMessage
	if err := DecodeStrict([]byte(`{"type":"heartbeat","sent_at":123}`), &hb); err != nil {
		t.Fatalf("valid heartbeat rejected: %v", err)
	}
	if err := DecodeStrict([]byte(`{"type":"heartbeat","sent_at":123,"extra":1}`), &hb); err == nil {
		t.Fatal("unknown field should be rejected")
	}
	if err := DecodeStrict([]byte(`{"type":"heartbeat","Type":"heartbeat","sent_at":123}`), &hb); err == nil {
		t.Fatal("case-folded duplicate key should be rejected")
	}
	if err := DecodeStrict([]byte(`{"type":"heartbeat","sent_at":123}{}`), &hb); err == nil {
		t.Fatal("trailing JSON should be rejected")
	}
}

func TestTranscriptGoldenVectorsSpec7_1(t *testing.T) {
	// Independent hand-encoded spec §7.1 vectors verifying fixed-width u16/u64
	// (no u16 length prefix on integer fields) and L(x)=u16_be(len)||x on byte/string fields.
	exporter := bytes.Repeat([]byte{0x01}, 32)
	sessionID := bytes.Repeat([]byte{0x02}, 16)
	serverNonce := bytes.Repeat([]byte{0x03}, 32)
	clientNonce := bytes.Repeat([]byte{0x04}, 32)
	deviceID := bytes.Repeat([]byte{0x05}, 16)

	var wantClient []byte
	wantClient = append(wantClient, []byte("OnlyPrints-v2/bridge-auth/client")...)
	wantClient = append(wantClient, 0x00)
	wantClient = append(wantClient, 0x00, 0x20)
	wantClient = append(wantClient, exporter...)
	wantClient = append(wantClient, 0x00, 0x10)
	wantClient = append(wantClient, sessionID...)
	wantClient = append(wantClient, 0x00, 0x20)
	wantClient = append(wantClient, serverNonce...)
	wantClient = append(wantClient, 0x00, 0x20)
	wantClient = append(wantClient, clientNonce...)
	wantClient = append(wantClient, 0x00, 0x10)
	wantClient = append(wantClient, deviceID...)
	// Fixed u16(protocol_version = 1) directly, NO length prefix.
	wantClient = append(wantClient, 0x00, 0x01)
	// L("bridge.onlyprints.cc") (len=20=0x0014)
	wantClient = append(wantClient, 0x00, 0x14)
	wantClient = append(wantClient, []byte("bridge.onlyprints.cc")...)
	// L("2.0.1") (len=5=0x0005)
	wantClient = append(wantClient, 0x00, 0x05)
	wantClient = append(wantClient, []byte("2.0.1")...)

	gotClient, err := ClientAuthTranscript(
		exporter, sessionID, serverNonce, clientNonce, deviceID,
		1, "bridge.onlyprints.cc", "2.0.1",
	)
	if err != nil {
		t.Fatalf("ClientAuthTranscript: %v", err)
	}
	if !bytes.Equal(gotClient, wantClient) {
		t.Fatalf("client transcript mismatch:\ngot:  %s\nwant: %s", hex.EncodeToString(gotClient), hex.EncodeToString(wantClient))
	}

	var wantServer []byte
	wantServer = append(wantServer, []byte("OnlyPrints-v2/bridge-auth/server")...)
	wantServer = append(wantServer, 0x00)
	wantServer = append(wantServer, 0x00, 0x20)
	wantServer = append(wantServer, exporter...)
	wantServer = append(wantServer, 0x00, 0x10)
	wantServer = append(wantServer, sessionID...)
	wantServer = append(wantServer, 0x00, 0x20)
	wantServer = append(wantServer, clientNonce...)
	wantServer = append(wantServer, 0x00, 0x20)
	wantServer = append(wantServer, serverNonce...)
	wantServer = append(wantServer, 0x00, 0x10)
	wantServer = append(wantServer, deviceID...)
	// Fixed u16(protocol_version = 1)
	wantServer = append(wantServer, 0x00, 0x01)
	// Fixed u64(connection_epoch = 0x0102030405060708)
	wantServer = append(wantServer, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
	// Fixed u64(server_time = 0x0000019000000001)
	wantServer = append(wantServer, 0x00, 0x00, 0x01, 0x90, 0x00, 0x00, 0x00, 0x01)
	// Fixed u64(session_expires_at = 0x0000019005265c01)
	wantServer = append(wantServer, 0x00, 0x00, 0x01, 0x90, 0x05, 0x26, 0x5c, 0x01)

	gotServer, err := ServerAuthTranscript(
		exporter, sessionID, clientNonce, serverNonce, deviceID,
		1, 0x0102030405060708, 0x0000019000000001, 0x0000019005265c01,
	)
	if err != nil {
		t.Fatalf("ServerAuthTranscript: %v", err)
	}
	if !bytes.Equal(gotServer, wantServer) {
		t.Fatalf("server transcript mismatch:\ngot:  %s\nwant: %s", hex.EncodeToString(gotServer), hex.EncodeToString(wantServer))
	}
}
