package setupui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// PrinterSpec is one entry of the local, owner-controlled adapters file (0600).
type PrinterSpec struct {
	HAURL          string `json:"ha_url,omitempty"`
	HAToken        string `json:"ha_token,omitempty"`
	EntityPrefix   string `json:"entity_prefix,omitempty"`
	ShowTaskName   bool   `json:"show_task_name,omitempty"`
	ActionsEnabled bool   `json:"actions_enabled,omitempty"`
	Type           string `json:"type"`
	LocalRef       string `json:"local_ref"`
	Vendor         string `json:"vendor"`
	Model          string `json:"model"`
	RTSPURL        string `json:"rtsp_url,omitempty"`
	BaseURL        string `json:"base_url,omitempty"`
	Source         string `json:"source,omitempty"`
	// Direct LAN adapters (bambu_direct, moonraker, prusalink, octoprint); never leave the Bridge.
	Host         string `json:"host,omitempty"`
	Serial       string `json:"serial,omitempty"`
	AccessCode   string `json:"access_code,omitempty"`
	APIKey        string `json:"api_key,omitempty"`
	VideoRTSPURL  string `json:"video_rtsp_url,omitempty"`
	VideoMJPEGURL string `json:"video_mjpeg_url,omitempty"`
	Go2RTCURL     string `json:"go2rtc_url,omitempty"`
	Go2RTCSource  string `json:"go2rtc_source,omitempty"`
}

type LocalConfig struct {
	AutoOffMinutes int `json:"auto_off_minutes,omitempty"`
	// RemoteStart: "always" or "while_printing" (default) (fail-closed when the
	// print status is unknown).
	RemoteStart string        `json:"remote_start"`
	IngestHosts []string      `json:"ingest_hosts"`
	Printers    []PrinterSpec `json:"printers"`
}

func LoadLocalConfig(path string) (*LocalConfig, error) {
	// The file may hold camera credentials: require owner-only permissions.
	b, err := readConfig(path)
	if err != nil {
		return nil, fmt.Errorf("read adapters file: %w", err)
	}
	var lc LocalConfig
	if err := bridgev1.DecodeStrict(b, &lc); err != nil {
		return nil, errors.New("invalid adapters file")
	}
	if lc.RemoteStart == "" {
		lc.RemoteStart = "while_printing"
	}
	if lc.RemoteStart != "always" && lc.RemoteStart != "while_printing" {
		return nil, fmt.Errorf("invalid remote_start %q", lc.RemoteStart)
	}
	if len(lc.Printers) == 0 {
		return nil, errors.New("adapters file lists no printers")
	}
	return &lc, nil
}

func SaveLocalConfig(path string, lc *LocalConfig) error {
	if err := PrepareDir(filepath.Dir(path)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(lc, "", "  ")
	if err != nil || len(b) > config.MaxSecretSize {
		return errors.New("invalid or oversized config")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".adapters-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
