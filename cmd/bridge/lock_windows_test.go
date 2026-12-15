//go:build windows

package main

import "testing"

func TestWindowsExclusive(t *testing.T) {
	dir := t.TempDir()
	release, err := lockBridge(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if other, err := lockBridge(dir); err == nil {
		other()
		t.Fatal("concurrent lock")
	}
}
