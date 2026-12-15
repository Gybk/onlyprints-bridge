//go:build !windows

package main

func lockBridge(string) (func(), error) { return func() {}, nil }
