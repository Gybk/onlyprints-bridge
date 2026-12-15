package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/google/uuid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/setupui"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

// Release packagers inject the offline public keys as compact JSON.
var platformRoots string

func loadRoots(getenv func(string) string) ([]ed25519.PublicKey, error) {
	rb := []byte(platformRoots)
	if path := getenv("OP_BRIDGE_ROOT_PKS_FILE"); path != "" {
		var err error
		rb, err = config.ReadSecretPath(path, false)
		if err != nil {
			return nil, err
		}
	}
	if len(rb) == 0 {
		return nil, nil
	}
	var roots []ed25519.PublicKey
	if json.Unmarshal(rb, &roots) != nil || len(roots) == 0 {
		return nil, errors.New("invalid platform root keys file")
	}
	for _, pk := range roots {
		if crypto.ValidatePublicKey(pk) != nil {
			return nil, errors.New("invalid platform root key")
		}
	}
	return roots, nil
}

func setupFlags(args []string, noBrowser bool) (setup, browser bool, err error) {
	for _, arg := range args {
		switch arg {
		case "setup", "--setup":
			setup = true
		case "--no-browser":
			noBrowser = true
		default:
			return false, false, errors.New("usage: onlyprints-bridge [setup | --setup] [--no-browser]")
		}
	}
	return setup, !noBrowser, nil
}

func adaptersFile(cfg config.BridgeConfig, getenv func(string) string) string {
	if path := getenv("OP_BRIDGE_ADAPTERS_FILE"); path != "" {
		return path
	}
	return filepath.Join(cfg.StateDir, "adapters.json")
}

func needsSetup(cfg config.BridgeConfig, getenv func(string) string) bool {
	if _, err := os.Stat(adaptersFile(cfg, getenv)); errors.Is(err, os.ErrNotExist) {
		return true
	}
	id, err := setupui.LoadIdentity(cfg.StateDir)
	return err == nil && (id.DeviceID == uuid.Nil || id.ChannelID == uuid.Nil)
}

func openBrowser(address string) error {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		c = exec.Command("open", address)
	case "windows":
		c = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", address)
	default:
		c = exec.Command("xdg-open", address)
	}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

func interactive() bool {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err == nil && !os.SameFile(st, null)
}

func bridgeConfig(desktop bool, getenv func(string) string) (config.BridgeConfig, error) {
	if desktop && getenv("OP_BRIDGE_STATE_DIR") == "" {
		if _, err := os.Stat("/var/lib/onlyprints-bridge/device.key"); runtime.GOOS == "windows" || errors.Is(err, os.ErrNotExist) {
			dir, err := os.UserConfigDir()
			if err != nil {
				return config.BridgeConfig{}, err
			}
			return config.LoadBridge(func(k string) string {
				if k == "OP_BRIDGE_STATE_DIR" {
					return filepath.Join(dir, "onlyprints-bridge")
				}
				return getenv(k)
			})
		}
	}
	return config.LoadBridge(getenv)
}

func wizard(ctx context.Context, cfg config.BridgeConfig, browser bool) error {
	roots, err := loadRoots(os.Getenv)
	if err != nil {
		return err
	}
	s, err := setupui.Listen("", setupui.Options{StateDir: cfg.StateDir, AdaptersPath: adaptersFile(cfg, os.Getenv), ControlURL: os.Getenv("OP_BRIDGE_CONTROL_URL"), Roots: roots, Version: version, Build: buildAdapters})
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "Откройте настройки Bridge на этом компьютере. Не передавайте ссылку другим людям.\n"+s.URL())
	if browser && openBrowser(s.URL()) != nil {
		fmt.Fprintln(os.Stderr, "Откройте ссылку вручную в браузере.")
	}
	return s.Serve(ctx)
}
