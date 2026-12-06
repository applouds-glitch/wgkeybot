//go:build !wgdebug

package main

// apiDebugOverride: none in a release (see the debug build's).
func apiDebugOverride() string { return "" }

// teamsDebugOff: never in a release; VK Teams always goes first.
func teamsDebugOff() bool { return false }
