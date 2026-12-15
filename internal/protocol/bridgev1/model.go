package bridgev1

import (
	"encoding/hex"
	"errors"
)

const (
	// MaxModelChunkBytes bounds the raw binary payload inside one ModelChunkMessage
	// so the base64 JSON wire frame stays safely under RuntimeMaxFrameBytes (16 KiB).
	MaxModelChunkBytes = 8192
	// MaxModelChunks bounds the total chunks per model transfer (64 * 8192 = 512 KiB).
	MaxModelChunks = 64
)

var (
	errInvalidModelChunk = errors.New("bridgev1: invalid model_chunk")
	errInvalidModelClear = errors.New("bridgev1: invalid model_clear")
)

// ModelChunkMessage delivers one gzip-compressed OP3D chunk from Bridge to Control Plane.
type ModelChunkMessage struct {
	Type      string `json:"type"`
	LocalRef  string `json:"local_ref"`
	ModelHash string `json:"model_hash"`
	Seq       uint16 `json:"seq"`
	Total     uint16 `json:"total"`
	Data      []byte `json:"data"`
}

// ModelClearMessage clears the active 3D print model on the channel when the job resets to idle.
type ModelClearMessage struct {
	Type     string `json:"type"`
	LocalRef string `json:"local_ref"`
}

// ValidSHA256Hex reports whether s is a 64-character hex string.
func ValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// DecodeModelChunk strictly validates and decodes a runtime model_chunk frame.
func DecodeModelChunk(raw []byte) (ModelChunkMessage, error) {
	var msg ModelChunkMessage
	if typ, err := PeekType(raw); err != nil || typ != TypeModelChunk || DecodeStrict(raw, &msg) != nil {
		return ModelChunkMessage{}, errInvalidModelChunk
	}
	if !ValidRef(msg.LocalRef) || !ValidSHA256Hex(msg.ModelHash) ||
		msg.Total == 0 || msg.Total > MaxModelChunks || msg.Seq >= msg.Total ||
		len(msg.Data) == 0 || len(msg.Data) > MaxModelChunkBytes {
		return ModelChunkMessage{}, errInvalidModelChunk
	}
	return msg, nil
}

// DecodeModelClear strictly validates and decodes a runtime model_clear frame.
func DecodeModelClear(raw []byte) (ModelClearMessage, error) {
	var msg ModelClearMessage
	if typ, err := PeekType(raw); err != nil || typ != TypeModelClear || DecodeStrict(raw, &msg) != nil {
		return ModelClearMessage{}, errInvalidModelClear
	}
	if !ValidRef(msg.LocalRef) {
		return ModelClearMessage{}, errInvalidModelClear
	}
	return msg, nil
}
