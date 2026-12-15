package octoprint

import (
	"context"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const jobKeySep = "\x00"

// ActiveJobKey returns the active OctoPrint origin/path key when printing or paused.
func (a *Adapter) ActiveJobKey(_ context.Context) (string, error) {
	a.mu.Lock()
	st := a.status
	orig := strings.TrimSpace(a.origin)
	p := strings.TrimSpace(a.path)
	a.mu.Unlock()
	if (st != "printing" && st != "paused") || p == "" {
		return "", nil
	}
	if orig == "" {
		orig = "local"
	}
	if orig != "local" && orig != "sdcard" {
		return "", nil
	}
	return orig + jobKeySep + p, nil
}

// FetchPrintModel downloads the active print file from OctoPrint /downloads/files/<origin>/<path>.
func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	orig, rawPath, ok := strings.Cut(jobKey, jobKeySep)
	if !ok || (orig != "local" && orig != "sdcard") {
		return nil, adapter.ErrUnsupported
	}
	rel, ok := lan.EscapeRelPath(rawPath)
	if !ok {
		return nil, adapter.ErrUnsupported
	}
	data, err := a.GetBytes(ctx, "/downloads/files/"+orig+"/"+rel, lan.MaxModelDownloadBytes)
	if err != nil {
		return nil, err
	}
	return lan.DecodeModelFile(data, rawPath, "")
}
