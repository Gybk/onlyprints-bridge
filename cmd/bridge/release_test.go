package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/updater"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

func releaseFixture(t *testing.T, kid string) (dest, src, signed, roots string, pk ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	dest = filepath.Join(dir, "bridge")
	src = filepath.Join(dir, "file")
	signed = filepath.Join(dir, "signed")
	pk, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if kid == "" {
		kid = crypto.KeyID(pk)
	}
	rb, _ := json.Marshal(map[string]ed25519.PublicKey{kid: pk})
	now := time.Now().Unix()
	env, err := crypto.SignEnvelope(sk, crypto.DSTReleaseManifest, kid, updater.ReleaseManifest{V: 1, Channel: "stable", Version: "2.0.0", PublishedAt: now, ExpiresAt: now + 600, Artifacts: map[string]updater.Artifact{runtime.GOOS + "/" + runtime.GOARCH: {URL: "https://example.test/bridge", Size: 3, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("new")))}}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	for name, b := range map[string][]byte{dest: []byte("old"), src: []byte("new"), signed: raw} {
		if err = os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dest, src, signed, string(rb), pk
}

func TestLocalRelease(t *testing.T) {
	dest, src, signed, roots, _ := releaseFixture(t, "root")
	dir := filepath.Dir(dest)
	for i, op := range []string{"check-release", "apply-release"} {
		if err := localRelease(context.Background(), []string{op, signed, src}, filepath.Join(dir, "state"), dest, "1.0.0", roots, io.Discard); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(dest)
		if err != nil || string(b) != []string{"old", "new"}[i] {
			t.Fatal(err, string(b))
		}
	}
}

func TestBuiltBridgeChecksRelease(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("requires make")
	}
	for name, kid := range map[string]string{"separate roots": "release", "platform fallback": ""} {
		t.Run(name, func(t *testing.T) {
			_, src, signed, roots, pk := releaseFixture(t, kid)
			if kid != "" {
				other, _, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				pk = other
			} else {
				roots = ""
			}
			platform, _ := json.Marshal([]ed25519.PublicKey{pk})
			dir := t.TempDir()
			name := "onlyprints-bridge-" + runtime.GOOS + "-" + runtime.GOARCH
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			build := exec.Command("make", "-C", "../..", "release-bridge", "VERSION=1.0.0", "DIST_DIR="+dir, "BRIDGE_TARGETS="+runtime.GOOS+"/"+runtime.GOARCH, "PLATFORM_ROOTS="+string(platform), "RELEASE_ROOTS="+roots)
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build: %v %s", err, out)
			}
			binary := filepath.Join(dir, name)
			image, err := os.ReadFile(binary)
			if err != nil || !bytes.Contains(image, platform) || (roots != "" && !bytes.Contains(image, []byte(roots))) {
				t.Fatalf("missing embedded roots: %v", err)
			}
			check := exec.Command(binary, "check-release", signed, src)
			check.Env = append(os.Environ(), "OP_BRIDGE_STATE_DIR="+filepath.Join(dir, "state"))
			out, err := check.CombinedOutput()
			var notice updater.UpdateNotice
			if err != nil || json.Unmarshal(out, &notice) != nil || notice.Version != "2.0.0" {
				t.Fatalf("check-release: %v %s", err, out)
			}
		})
	}
}
