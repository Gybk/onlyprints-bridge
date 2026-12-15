package agent

import (
	"testing"
	"time"
)

func TestAutoOff(t *testing.T) {
	now := time.Now()
	for _, state := range []string{"printing", "prepare", "running", "pause", "paused"} {
		for _, finish := range []string{"finished", "finish", "idle", "failed", "offline"} {
			a := AutoOff{Minutes: 1}
			if a.Update(finish, false, now) ||
				a.Update(finish, false, now.Add(time.Hour)) ||
				a.Update(state, false, now) ||
				a.Update(finish, false, now) ||
				a.Update(finish, false, now.Add(59*time.Second)) ||
				a.Update(finish, true, now.Add(time.Minute)) ||
				!a.Update(finish, false, now.Add(time.Minute)) {
				t.Fatal(state, finish)
			}
		}
	}
}
