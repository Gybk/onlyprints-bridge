package moonraker

import (
	"context"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

// ActiveJobKey returns the active Moonraker gcodes filename when printing or paused.
func (a *Adapter) ActiveJobKey(_ context.Context) (string, error) {
	a.mu.Lock()
	st := a.status
	fn := strings.TrimSpace(a.filename)
	a.mu.Unlock()
	if (st != "printing" && st != "paused") || fn == "" {
		return "", nil
	}
	return fn, nil
}

// FetchPrintModel downloads the active print file from Moonraker /server/files/gcodes/...
// and converts it into a compressed OP3D mesh.
func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	rel, ok := lan.EscapeRelPath(jobKey)
	if !ok {
		return nil, adapter.ErrUnsupported
	}
	data, err := a.GetBytes(ctx, "/server/files/gcodes/"+rel, lan.MaxModelDownloadBytes)
	if err != nil {
		return nil, err
	}
	return lan.DecodeModelFile(data, jobKey, "")
}
