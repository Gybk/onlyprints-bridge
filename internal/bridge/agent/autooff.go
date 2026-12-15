package agent

import (
	"strings"
	"time"
)

type AutoOff struct {
	Minutes       int
	wasPrinting   bool
	finishedSince time.Time
}

func Active(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "prepare", "printing", "pause", "paused":
		return true
	}
	return false
}

func (a *AutoOff) Update(status string, stale bool, now time.Time) bool {
	if stale {
		return false
	}
	if Active(status) {
		a.wasPrinting = true
		a.finishedSince = time.Time{}
		return false
	}
	if !a.wasPrinting {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finish", "finished", "idle", "failed", "offline":
		if a.finishedSince.IsZero() {
			a.finishedSince = now
			return false
		}
		if now.Sub(a.finishedSince) >= time.Duration(max(1, min(180, a.Minutes)))*time.Minute {
			a.wasPrinting = false
			a.finishedSince = time.Time{}
			return true
		}
	}
	return false
}
