package bambudirect

import (
	"context"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const jobKeySep = "\x00"

// ActiveJobKey returns an opaque local key representing the active Bambu print
// job, or "" when the printer is idle/offline or lacks job identifiers.
func (a *Adapter) ActiveJobKey(_ context.Context) (string, error) {
	a.st.Lock()
	ready := a.ready
	st := mapStatus(a.state.gcode)
	file := strings.TrimSpace(a.state.file)
	sub := strings.TrimSpace(a.state.subtask)
	a.st.Unlock()

	if !ready || (st != "printing" && st != "paused") {
		return "", nil
	}
	if file == "" && sub == "" {
		return "", nil
	}
	return file + jobKeySep + sub, nil
}

// FetchPrintModel downloads the active .gcode.3mf/.3mf over implicit FTPS (:990)
// with TLS session resumption and TOFU SPKI pinning, and encodes it to OP3D.
func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	if a.host == "" || a.cfg.AccessCode == "" || jobKey == "" {
		return nil, adapter.ErrUnsupported
	}
	file, sub, _ := strings.Cut(jobKey, jobKeySep)
	cands, hints := lan.BambuFTPSCandidates(file, sub)
	if len(cands) == 0 && len(hints) == 0 {
		return nil, adapter.ErrUnsupported
	}
	cfg := lan.FTPSConfig{
		Host:     a.host,
		User:     mqttUser,
		Password: a.cfg.AccessCode,
		PinKey:   lan.FTPSPinKey(a.cfg.LocalRef),
		Pins:     a.cfg.Pins,
	}
	name, raw, err := lan.FTPSDownloadFirst(ctx, cfg, cands, hints, lan.MaxModelDownloadBytes)
	if err != nil {
		return nil, err
	}
	return lan.DecodeModelFile(raw, name, "")
}
