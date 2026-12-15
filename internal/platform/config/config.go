// Package config loads typed process configuration from the environment and
// secrets from *_FILE paths.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MaxSecretSize bounds secret files; real secrets are a few hundred bytes.
const MaxSecretSize = 64 << 10

const maxShutdownTimeout = 5 * time.Minute

// ReadSecretFile reads the secret whose path is in the <envName>_FILE environment variable.
func ReadSecretFile(envName string, requireStrictPerm bool) ([]byte, error) {
	if envName == "" {
		return nil, errors.New("config: empty secret env name")
	}
	path := os.Getenv(envName + "_FILE")
	if path == "" {
		return nil, fmt.Errorf("config: %s_FILE is not set", envName)
	}
	b, err := ReadSecretPath(path, requireStrictPerm)
	if err != nil {
		return nil, fmt.Errorf("config: %s_FILE: %w", envName, err)
	}
	return b, nil
}

// ReadBinarySecretFile reads raw binary secret bytes from <envName>_FILE
// without stripping trailing CR/LF (required for raw cryptographic keys).
func ReadBinarySecretFile(envName string, requireStrictPerm bool) ([]byte, error) {
	if envName == "" {
		return nil, errors.New("config: empty secret env name")
	}
	path := os.Getenv(envName + "_FILE")
	if path == "" {
		return nil, fmt.Errorf("config: %s_FILE is not set", envName)
	}
	b, err := ReadBinarySecretPath(path, requireStrictPerm)
	if err != nil {
		return nil, fmt.Errorf("config: %s_FILE: %w", envName, err)
	}
	return b, nil
}

// ReadBinarySecretPath reads a secret file verbatim without trimming CR/LF.
func ReadBinarySecretPath(path string, requireStrictPerm bool) ([]byte, error) {
	f, err := openSecret(path, requireStrictPerm)
	if err != nil {
		return nil, fmt.Errorf("secret file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("secret file is not a regular file")
	}
	if requireStrictPerm {
		if perm := fi.Mode().Perm(); perm&^0o600 != 0 {
			return nil, fmt.Errorf("secret file permissions %#o exceed 0600", perm)
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return nil, errors.New("secret file has setuid, setgid or sticky bit")
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSecretSize+1))
	if err != nil {
		return nil, fmt.Errorf("secret file: read: %w", err)
	}
	if len(b) > MaxSecretSize {
		return nil, fmt.Errorf("secret file exceeds %d bytes", MaxSecretSize)
	}
	if len(b) == 0 {
		return nil, errors.New("secret file is empty")
	}
	return b, nil
}

// ReadSecretPath reads a text secret file and trims trailing CR/LF.
func ReadSecretPath(path string, requireStrictPerm bool) ([]byte, error) {
	b, err := ReadBinarySecretPath(path, requireStrictPerm)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) == 0 {
		return nil, errors.New("secret file is empty")
	}
	return b, nil
}

// Common holds settings shared by every process.
type Common struct {
	LogLevel        slog.Level
	ShutdownTimeout time.Duration
}

func (c Common) validate() error {
	if c.ShutdownTimeout <= 0 || c.ShutdownTimeout > maxShutdownTimeout {
		return fmt.Errorf("config: shutdown timeout %s must be in (0, %s]", c.ShutdownTimeout, maxShutdownTimeout)
	}
	return nil
}

// BridgeConfig configures the OnlyPrints Bridge.
type BridgeConfig struct {
	ServerURL       string
	StateDir        string
	LogLevel        slog.Level
	ShutdownTimeout time.Duration
}

// Validate requires a wss:// server URL without credentials and an absolute state directory.
func (c BridgeConfig) Validate() error {
	if err := (Common{c.LogLevel, c.ShutdownTimeout}).validate(); err != nil {
		return err
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Scheme != "wss" {
		return errors.New("config: bridge server URL must be an absolute wss:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: bridge server URL must not carry userinfo, query or fragment")
	}
	if err := validateHostname(u.Hostname()); err != nil {
		return fmt.Errorf("config: bridge server URL: %w", err)
	}
	if err := validateURLPort(u); err != nil {
		return err
	}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) != c.StateDir {
		return fmt.Errorf("config: bridge state dir must be a clean absolute path")
	}
	return nil
}

// LoadBridge reads BridgeConfig from getenv.
func LoadBridge(getenv func(string) string) (BridgeConfig, error) {
	common, err := loadCommon(getenv)
	if err != nil {
		return BridgeConfig{}, err
	}
	c := BridgeConfig{
		ServerURL:       envOr(getenv, "OP_BRIDGE_SERVER_URL", "wss://bridge.onlyprints.cc:8443/ws/bridge/v1"),
		StateDir:        envOr(getenv, "OP_BRIDGE_STATE_DIR", "/var/lib/onlyprints-bridge"),
		LogLevel:        common.LogLevel,
		ShutdownTimeout: common.ShutdownTimeout,
	}
	return c, c.Validate()
}

func loadCommon(getenv func(string) string) (Common, error) {
	var c Common
	if err := c.LogLevel.UnmarshalText([]byte(envOr(getenv, "OP_LOG_LEVEL", "info"))); err != nil {
		return Common{}, fmt.Errorf("config: OP_LOG_LEVEL: %w", err)
	}
	d, err := time.ParseDuration(envOr(getenv, "OP_SHUTDOWN_TIMEOUT", "15s"))
	if err != nil {
		return Common{}, fmt.Errorf("config: OP_SHUTDOWN_TIMEOUT: %w", err)
	}
	c.ShutdownTimeout = d
	return c, c.validate()
}

func envOr(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

// validatePort accepts decimal ports 1..65535.
func validatePort(p string) error {
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("config: port %q must be 1..65535", p)
	}
	return nil
}

func validateURLPort(u *url.URL) error {
	if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("config: empty port in %q", u.Host)
	}
	if p := u.Port(); p != "" {
		return validatePort(p)
	}
	return nil
}

// validateHostname enforces lower-case LDH DNS names: 1..253 bytes, labels
// 1..63 bytes of [a-z0-9-] not starting or ending with '-', no empty labels.
func validateHostname(h string) error {
	if h == "" || len(h) > 253 {
		return fmt.Errorf("invalid hostname %q", h)
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", h)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
				return fmt.Errorf("invalid hostname %q", h)
			}
		}
	}
	return nil
}
