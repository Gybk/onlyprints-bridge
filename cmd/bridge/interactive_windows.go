//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// interactive reports whether stdin is attached to a real Windows console
// (double-click from Explorer or terminal launch). os.SameFile against NUL
// cannot be used on Windows because CONIN$ and NUL both have zero file IDs.
func interactive() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}
