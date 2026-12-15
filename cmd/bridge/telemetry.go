package main

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/agent"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const missingStatusLimit = time.Minute

func (a *bridgeApp) finished(stream uuid.UUID, tel *bridgev1.TelemetryV1, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.autoStream != stream {
		a.autoStream = stream
		a.autoOff = agent.AutoOff{Minutes: a.minutes}
		a.missingSince = time.Time{}
		if a.policy != nil {
			a.autoOff.Update("printing", false, now)
		}
	}
	status := "unknown"
	if tel != nil {
		status = tel.Status
	}
	if a.policy != nil {
		if tel == nil || !tel.Online || status == "unknown" || status == "" {
			if a.missingSince.IsZero() {
				a.missingSince = now
			}
			return now.Sub(a.missingSince) >= missingStatusLimit
		}
		a.missingSince = time.Time{}
	}
	return a.autoOff.Update(status, false, now)
}

func (a *bridgeApp) poll(ctx context.Context, s session, now func() time.Time) {
	for _, ad := range a.adapters {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for ctx.Err() == nil {
				a.pollOnce(ctx, s, ad, now)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}
}

func (a *bridgeApp) pollOnce(ctx context.Context, s session, ad adapter.PrinterAdapter, now func() time.Time) {
	stream, gen, active := a.ctl.Publication(ad.LocalRef())
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	tel, err := ad.Telemetry(readCtx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		tel = nil
	}
	if active && a.finished(stream, tel, now()) {
		a.ctl.StopPublication(stream, gen)
	}
	if tel != nil {
		if err := s.SendTelemetry(ctx, tel); err != nil && ctx.Err() == nil {
			a.log.Warn("telemetry delivery failed")
		}
	}
}
