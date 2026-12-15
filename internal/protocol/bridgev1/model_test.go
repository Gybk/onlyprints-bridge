package bridgev1

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeModelChunkAndClear(t *testing.T) {
	validHash := strings.Repeat("ab", 32)
	msg := ModelChunkMessage{
		Type:      TypeModelChunk,
		LocalRef:  "printer-1",
		ModelHash: validHash,
		Seq:       0,
		Total:     2,
		Data:      []byte{1, 2, 3, 4},
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= RuntimeMaxFrameBytes {
		t.Fatalf("frame too large: %d", len(raw))
	}
	got, err := DecodeModelChunk(raw)
	if err != nil {
		t.Fatalf("DecodeModelChunk: %v", err)
	}
	if got.LocalRef != "printer-1" || got.ModelHash != validHash || !bytes.Equal(got.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected decoded chunk: %+v", got)
	}

	// Reject worst-case chunk exceeding MaxModelChunkBytes or Total > MaxModelChunks.
	bad := msg
	bad.Data = make([]byte, MaxModelChunkBytes+1)
	braw, _ := json.Marshal(bad)
	if _, err := DecodeModelChunk(braw); err == nil {
		t.Fatal("expected oversized chunk rejection")
	}

	badSeq := msg
	badSeq.Seq = badSeq.Total
	sraw, _ := json.Marshal(badSeq)
	if _, err := DecodeModelChunk(sraw); err == nil {
		t.Fatal("expected Seq >= Total rejection")
	}

	badHash := msg
	badHash.ModelHash = "not-hex"
	hraw, _ := json.Marshal(badHash)
	if _, err := DecodeModelChunk(hraw); err == nil {
		t.Fatal("expected invalid hash rejection")
	}

	// Worst-case valid 8192-byte payload still fits comfortably under 16 KiB frame limit.
	maxMsg := msg
	maxMsg.Data = bytes.Repeat([]byte{0x5a}, MaxModelChunkBytes)
	mraw, _ := json.Marshal(maxMsg)
	if len(mraw) >= RuntimeMaxFrameBytes {
		t.Fatalf("8192-byte chunk exceeded RuntimeMaxFrameBytes: %d >= %d", len(mraw), RuntimeMaxFrameBytes)
	}

	clrRaw, _ := json.Marshal(ModelClearMessage{Type: TypeModelClear, LocalRef: "printer-1"})
	clr, err := DecodeModelClear(clrRaw)
	if err != nil || clr.LocalRef != "printer-1" {
		t.Fatalf("DecodeModelClear: %v %+v", err, clr)
	}
	badClr, _ := json.Marshal(ModelClearMessage{Type: TypeModelClear, LocalRef: "192.168.1.5"})
	if _, err := DecodeModelClear(badClr); err == nil {
		t.Fatal("expected private IP local_ref rejection")
	}
}
