//go:build wgdebug

package main

import (
	"os"
	"path/filepath"
)

// apiDebugOverride is `api=` in files/ab.txt, read before every request to
// our API: "mirror" takes the API's own address out, "dnstun" both direct
// ways (apiDirectWays). The app reads the same line for its own requests
// (ApiRoute.override), so one switch on the phone moves both. Debug builds
// only: a release never reads the file.
func apiDebugOverride() string {
	return apiOverrideFromLines(abDebugFile())
}

// teamsDebugOff is `teams=off` in files/ab.txt, read before every credential
// fetch: the source the user chose goes alone, without VK Teams first
// (vk_teams.go). Debug builds only.
func teamsDebugOff() bool {
	return teamsOffFromLines(abDebugFile())
}

// abDebugFile is files/ab.txt, nil without one.
func abDebugFile() []byte {
	dir := stateDirPath()
	if dir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "ab.txt"))
	if err != nil {
		return nil
	}
	return data
}
