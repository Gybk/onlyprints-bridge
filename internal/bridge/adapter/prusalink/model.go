package prusalink

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

const jobKeySep = "\x00"

// ActiveJobKey resolves the active PrusaLink job download path (if non-bgcode).
func (a *Adapter) ActiveJobKey(ctx context.Context) (string, error) {
	a.mu.Lock()
	st := a.status
	hasJob := a.hasJob
	jobID := a.jobID
	dlPath := a.dlPath
	a.mu.Unlock()

	if (st != "printing" && st != "paused") || !hasJob {
		return "", nil
	}
	if dlPath == "" {
		var j jobResponse
		if _, err := a.Get(ctx, "/api/v1/job", &j); err != nil || j.ID == nil || *j.ID != jobID {
			return "", nil
		}
		dlPath = j.File.Refs.Download
		a.mu.Lock()
		if a.hasJob && a.jobID == jobID {
			a.dlPath = dlPath
		}
		a.mu.Unlock()
	}
	if dlPath == "" {
		return "", nil
	}
	return fmt.Sprintf("%d%s%s", jobID, jobKeySep, dlPath), nil
}

// FetchPrintModel downloads a PrusaLink print file when it is plain G-code, 3MF, or STL.
// Binary .bgcode files are cleanly skipped with adapter.ErrUnsupported.
func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	_, dlPath, ok := strings.Cut(jobKey, jobKeySep)
	if !ok || !validPrusaDownloadPath(dlPath) {
		return nil, adapter.ErrUnsupported
	}
	if strings.HasSuffix(strings.ToLower(dlPath), ".bgcode") {
		return nil, adapter.ErrUnsupported
	}
	data, err := a.GetBytes(ctx, dlPath, lan.MaxModelDownloadBytes)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("GCDE")) {
		return nil, adapter.ErrUnsupported
	}
	return lan.DecodeModelFile(data, dlPath, "")
}

func validPrusaDownloadPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	if strings.ContainsAny(p, "?#\r\n\x00\\") || strings.Contains(p, "..") {
		return false
	}
	cleaned := path.Clean(p)
	return strings.HasPrefix(cleaned, "/")
}
