package ffmpeg

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestEnsureDownloadVerifyAndCache(t *testing.T) {
	payload := []byte("fake-ffmpeg-binary-payload-v1")
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	gzBytes := gzBuf.Bytes()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(gzBytes)
	}))
	defer srv.Close()

	spec := assetSpec{
		URL:       srv.URL + "/ffmpeg.gz",
		GZSHA256:  sha256Hex(gzBytes),
		BinSHA256: sha256Hex(payload),
		BinName:   "ffmpeg-test",
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	noEnv := func(string) string { return "" }
	noLook := func(string) (string, error) { return "", errors.New("not found") }

	got1, err := ensure(context.Background(), stateDir, noEnv, noLook, spec, srv.Client())
	if err != nil {
		t.Fatalf("first ensure failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 download hit, got %d", hits.Load())
	}
	raw, err := os.ReadFile(got1)
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("cached payload mismatch: err=%v", err)
	}

	got2, err := ensure(context.Background(), stateDir, noEnv, noLook, spec, srv.Client())
	if err != nil || got2 != got1 || hits.Load() != 1 {
		t.Fatalf("expected cached hit without download: got=%q err=%v hits=%d", got2, err, hits.Load())
	}

	// Tamper with expected hash -> must refuse and not create target file.
	badSpec := spec
	badSpec.BinSHA256 = stringsRepeat("0", 64)
	badDir := filepath.Join(t.TempDir(), "bad")
	if _, err := ensure(context.Background(), badDir, noEnv, noLook, badSpec, srv.Client()); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
	if _, err := os.Stat(filepath.Join(badDir, "bin", badSpec.BinName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bad binary must not remain on disk")
	}
}

func TestEnsureCustomPath(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "my-ffmpeg")
	if err := os.WriteFile(custom, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := ensure(context.Background(), "", func(k string) string {
		if k == "OP_BRIDGE_FFMPEG_PATH" {
			return custom
		}
		return ""
	}, nil, assetSpec{}, http.DefaultClient)
	if err != nil || got != custom {
		t.Fatalf("got (%q, %v), want %q", got, err, custom)
	}
}

func stringsRepeat(s string, n int) string {
	var b bytes.Buffer
	for range n {
		b.WriteString(s)
	}
	return b.String()
}
