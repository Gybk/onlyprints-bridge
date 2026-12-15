package config

import (
	"bytes"

	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecret(t *testing.T, content []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadSecretFileFromEnvTrimsOnlyTrailingCRLF(t *testing.T) {
	path := writeSecret(t, []byte("  s3cr3t value\nline2\r\n\n"), 0o600)
	t.Setenv("OP_TEST_SECRET_FILE", path)

	got, err := ReadSecretFile("OP_TEST_SECRET", true)
	if err != nil {
		t.Fatalf("ReadSecretFile: %v", err)
	}
	if want := []byte("  s3cr3t value\nline2"); !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReadSecretFileKeepsBinaryAndTrailingSpaces(t *testing.T) {
	raw := []byte{0x00, 0xff, ' ', 0x01, ' '}
	got, err := ReadSecretPath(writeSecret(t, raw, 0o400), true)
	if err != nil {
		t.Fatalf("ReadSecretPath: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("got %x, want %x", got, raw)
	}
}

func TestReadSecretFileStrictPermissions(t *testing.T) {
	cases := []struct {
		mode    os.FileMode
		strict  bool
		wantErr bool
	}{
		{0o600, true, false},
		{0o400, true, false},
		{0o640, true, true},
		{0o604, true, true},
		{0o644, true, true},
		{0o660, true, true},
		{0o644, false, false},
	}
	for _, tc := range cases {
		path := writeSecret(t, []byte("value-not-in-errors"), tc.mode)
		_, err := ReadSecretPath(path, tc.strict)
		if (err != nil) != tc.wantErr {
			t.Errorf("mode %o strict=%v: err=%v, wantErr=%v", tc.mode, tc.strict, err, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "value-not-in-errors") {
			t.Errorf("error leaks secret content: %v", err)
		}
	}
}

func TestReadSecretFileFailures(t *testing.T) {
	dir := t.TempDir()

	t.Run("env var unset", func(t *testing.T) {
		t.Setenv("OP_TEST_UNSET_FILE", "")
		if _, err := ReadSecretFile("OP_TEST_UNSET", true); err == nil {
			t.Fatal("expected error for unset *_FILE variable")
		}
	})
	t.Run("empty env name", func(t *testing.T) {
		if _, err := ReadSecretFile("", true); err == nil {
			t.Fatal("expected error for empty env name")
		}
	})
	t.Run("missing file", func(t *testing.T) {
		if _, err := ReadSecretPath(filepath.Join(dir, "absent"), true); err == nil {
			t.Fatal("expected error for missing file")
		}
	})
	t.Run("empty file", func(t *testing.T) {
		if _, err := ReadSecretPath(writeSecret(t, nil, 0o600), true); err == nil {
			t.Fatal("expected error for empty file")
		}
	})
	t.Run("only newlines", func(t *testing.T) {
		if _, err := ReadSecretPath(writeSecret(t, []byte("\r\n\n"), 0o600), true); err == nil {
			t.Fatal("expected error for newline-only file")
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := ReadSecretPath(dir, false); err == nil {
			t.Fatal("expected error for directory")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), MaxSecretSize+1)
		if _, err := ReadSecretPath(writeSecret(t, big, 0o600), true); err == nil {
			t.Fatal("expected error for oversized secret")
		}
	})
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadRejectsBadEnvValues(t *testing.T) {
	if _, err := LoadBridge(envMap(map[string]string{"OP_LOG_LEVEL": "loud"})); err == nil {
		t.Error("expected error for bad log level")
	}
	if _, err := LoadBridge(envMap(map[string]string{"OP_SHUTDOWN_TIMEOUT": "soon"})); err == nil {
		t.Error("expected error for bad duration")
	}
}

func TestBridgeConfig(t *testing.T) {
	cfg, err := LoadBridge(envMap(map[string]string{"OP_BRIDGE_STATE_DIR": "/var/lib/onlyprints-bridge"}))
	if err != nil {
		t.Fatalf("LoadBridge: %v", err)
	}
	if want := "wss://bridge.onlyprints.cc:8443/ws/bridge/v1"; cfg.ServerURL != want {
		t.Fatalf("default ServerURL = %q, want %q", cfg.ServerURL, want)
	}
	mutations := map[string]func(*BridgeConfig){
		"plain ws":          func(c *BridgeConfig) { c.ServerURL = "ws://bridge.onlyprints.cc/ws/bridge/v1" },
		"https scheme":      func(c *BridgeConfig) { c.ServerURL = "https://bridge.onlyprints.cc/ws/bridge/v1" },
		"userinfo":          func(c *BridgeConfig) { c.ServerURL = "wss://a:b@bridge.onlyprints.cc/ws/bridge/v1" },
		"query":             func(c *BridgeConfig) { c.ServerURL = "wss://bridge.onlyprints.cc/ws/bridge/v1?token=x" },
		"relative statedir": func(c *BridgeConfig) { c.StateDir = "state" },
		"empty statedir":    func(c *BridgeConfig) { c.StateDir = "" },
	}
	for name, mutate := range mutations {
		c := cfg
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestReadSecretStrictModeRejectsExtraModeBits(t *testing.T) {
	for _, mode := range []os.FileMode{0o700, 0o500, 0o610, 0o601, 0o640} {
		if _, err := ReadSecretPath(writeSecret(t, []byte("v"), mode), true); err == nil {
			t.Errorf("mode %#o accepted in strict mode", mode)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if _, err := ReadSecretPath(writeSecret(t, []byte("v"), mode), true); err != nil {
			t.Errorf("mode %#o rejected in strict mode: %v", mode, err)
		}
	}
}
