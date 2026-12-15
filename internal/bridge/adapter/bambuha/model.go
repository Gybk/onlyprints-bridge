package bambuha

import (
	"context"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const jobKeySep = "\x00"

// ActiveJobKey returns an opaque local key for the active print job inferred
// from Home Assistant Bambu sensor states, or "" when not actively printing.
func (a *Adapter) ActiveJobKey(_ context.Context) (string, error) {
	a.modelMu.Lock()
	st := a.lastStatus
	file := strings.TrimSpace(a.lastGCodeFile)
	task := strings.TrimSpace(a.lastTaskName)
	a.modelMu.Unlock()

	if !isActiveStatus(st) {
		return "", nil
	}
	if file == "" && task == "" {
		return "", nil
	}
	return file + jobKeySep + task, nil
}

func isActiveStatus(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "printing", "running", "prepare", "paused", "pause":
		return true
	default:
		return false
	}
}

// FetchPrintModel connects to the Bambu printer's local implicit FTPS (:990)
// using the configured FTPSHost and AccessCode to fetch the active .3mf/.gcode.
func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	if a.cfg.FTPSHost == "" || a.cfg.AccessCode == "" || jobKey == "" {
		return nil, adapter.ErrUnsupported
	}
	if !lan.ValidHost(a.cfg.FTPSHost) {
		return nil, adapter.ErrUnsupported
	}
	file, task, _ := strings.Cut(jobKey, jobKeySep)
	cands, hints := lan.BambuFTPSCandidates(file, task)
	if len(cands) == 0 && len(hints) == 0 {
		return nil, adapter.ErrUnsupported
	}

	a.modelMu.Lock()
	trayColor := a.lastTrayColor
	a.modelMu.Unlock()

	cfg := lan.FTPSConfig{
		Host:     a.cfg.FTPSHost,
		Port:     a.ftpsPort,
		User:     "bblp",
		Password: a.cfg.AccessCode,
		PinKey:   lan.FTPSPinKey(a.cfg.LocalRef),
		Pins:     a.cfg.Pins,
	}
	name, raw, err := lan.FTPSDownloadFirst(ctx, cfg, cands, hints, lan.MaxModelDownloadBytes)
	if err != nil {
		return nil, err
	}
	return lan.DecodeModelFile(raw, name, trayColor)
}
