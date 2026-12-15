package main

import (
	"path/filepath"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/setupui"
)

func TestSetupConfig(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	if !needsSetup(f.cfg, f.getenv) {
		t.Fatal("missing adapters")
	}
	lc := localConfig{RemoteStart: "while_printing", Printers: []printerSpec{{LocalRef: "printer-1", Type: "moonraker", BaseURL: "http://localhost:7125", APIKey: "private"}}}
	path := filepath.Join(f.dir, "adapters.json")
	if err := setupui.SaveLocalConfig(path, &lc); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadLocalConfig(path)
	if err != nil || loaded.Printers[0].APIKey != "private" || needsSetup(f.cfg, f.getenv) {
		t.Fatal("setup not reusable")
	}
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	closeAdapters(app.adapters)
}

func TestSetupFlags(t *testing.T) {
	for _, args := range [][]string{{"setup", "--no-browser"}, {"--setup", "--no-browser"}} {
		setup, browser, err := setupFlags(args, false)
		if err != nil || !setup || browser {
			t.Fatal("setup flags")
		}
	}
	setup, browser, err := setupFlags(nil, true)
	if err != nil || setup || browser {
		t.Fatal("noninteractive flags")
	}
}

func TestBridgeConfigDesktopDefault(t *testing.T) {
	cfg, err := bridgeConfig(true, func(string) string { return "" })
	if err != nil {
		t.Fatalf("bridgeConfig(desktop=true): %v", err)
	}
	if !filepath.IsAbs(cfg.StateDir) || filepath.Base(cfg.StateDir) != "onlyprints-bridge" {
		t.Fatalf("unexpected StateDir: %q", cfg.StateDir)
	}
}
