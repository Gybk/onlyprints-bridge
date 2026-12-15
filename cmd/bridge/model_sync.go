package main

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/model3d"
)

const (
	modelPollInterval     = 5 * time.Second
	modelInitialDelay     = time.Second
	modelFetchTimeout     = 45 * time.Second
	modelUnsupportedDelay = 10 * time.Minute
)

type modelSender interface {
	SendModel(ctx context.Context, localRef, modelHash string, meshGzip []byte) error
	SendModelClear(ctx context.Context, localRef string) error
}

type modelSyncState struct {
	sentJobKey string
	sentHash   string
	failJobKey string
	failCount  int
	nextRetry  time.Time
}

func (a *bridgeApp) syncModels(ctx context.Context, s session) {
	ms, ok := s.(modelSender)
	if !ok {
		return
	}
	for _, ad := range a.adapters {
		mp, ok := ad.(adapter.ModelProvider)
		if !ok {
			continue
		}
		localRef := ad.LocalRef()
		go func() {
			timer := time.NewTimer(modelInitialDelay)
			defer timer.Stop()
			var st modelSyncState
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				a.syncModelOnce(ctx, ms, localRef, mp, &st, time.Now)
				timer.Reset(modelPollInterval)
			}
		}()
	}
}

func (a *bridgeApp) syncModelOnce(ctx context.Context, ms modelSender, localRef string, mp adapter.ModelProvider, st *modelSyncState, now func() time.Time) {
	if ctx.Err() != nil {
		return
	}
	keyCtx, cancelKey := context.WithTimeout(ctx, 3*time.Second)
	jobKey, err := mp.ActiveJobKey(keyCtx)
	cancelKey()
	if err != nil || ctx.Err() != nil {
		return
	}
	if jobKey == "" {
		st.failJobKey = ""
		st.failCount = 0
		st.nextRetry = time.Time{}
		if st.sentHash != "" {
			if err := ms.SendModelClear(ctx, localRef); err != nil {
				if ctx.Err() == nil && a.log != nil {
					a.log.Warn("print model clear failed", "local_ref", localRef)
				}
				return
			}
			st.sentJobKey = ""
			st.sentHash = ""
			if a.log != nil {
				a.log.Info("print model cleared", "local_ref", localRef)
			}
		}
		return
	}

	if jobKey == st.sentJobKey && st.sentHash != "" {
		return
	}
	curNow := now()
	if jobKey == st.failJobKey && curNow.Before(st.nextRetry) {
		return
	}

	fetchCtx, cancelFetch := context.WithTimeout(ctx, modelFetchTimeout)
	pm, err := mp.FetchPrintModel(fetchCtx, jobKey)
	cancelFetch()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		st.failJobKey = jobKey
		if errors.Is(err, adapter.ErrUnsupported) {
			st.nextRetry = now().Add(modelUnsupportedDelay)
			return
		}
		st.failCount++
		st.nextRetry = now().Add(modelBackoff(st.failCount))
		if a.log != nil {
			a.log.Warn("print model fetch failed", "local_ref", localRef, "attempt", st.failCount, "reason", safeModelErrKind(err))
		}
		return
	}
	if pm == nil || pm.SHA256 == "" || len(pm.OP3DBytes) == 0 {
		return
	}

	if pm.SHA256 != st.sentHash || jobKey != st.sentJobKey {
		if err := ms.SendModel(ctx, localRef, pm.SHA256, pm.OP3DBytes); err != nil {
			if ctx.Err() == nil && a.log != nil {
				a.log.Warn("print model upload failed", "local_ref", localRef)
			}
			st.failJobKey = jobKey
			st.failCount++
			st.nextRetry = now().Add(modelBackoff(st.failCount))
			return
		}
		st.sentJobKey = jobKey
		st.sentHash = pm.SHA256
		st.failJobKey = ""
		st.failCount = 0
		st.nextRetry = time.Time{}
		if a.log != nil {
			a.log.Info("print model uploaded", "local_ref", localRef, "bytes", len(pm.OP3DBytes), "source", pm.SourceKind)
		}
	}
}

func modelBackoff(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 30 * time.Second
	case attempt == 2:
		return 2 * time.Minute
	default:
		return 5 * time.Minute
	}
}

func safeModelErrKind(err error) string {
	var fe *lan.FTPSStageError
	if errors.As(err, &fe) {
		if fe.Code > 0 {
			return "ftps_" + fe.Stage + "_" + strconv.Itoa(fe.Code)
		}
		return "ftps_" + fe.Stage
	}
	switch {
	case errors.Is(err, model3d.ErrEmpty):
		return "model_empty"
	case errors.Is(err, model3d.ErrTooLarge):
		return "model_too_large"
	case errors.Is(err, model3d.ErrInvalid):
		return "model_invalid"
	case errors.Is(err, lan.ErrUnavailable):
		return "unavailable"
	default:
		return "other"
	}
}
