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
	dir := stateDirPath()
	if dir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, "ab.txt"))
	if err != nil {
		return ""
	}
	return apiOverrideFromLines(data)
}
