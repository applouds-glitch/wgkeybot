//go:build !wgdebug

package main

// apiDebugOverride: none in a release (see the debug build's).
func apiDebugOverride() string { return "" }
