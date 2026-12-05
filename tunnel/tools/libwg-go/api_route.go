/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "C"

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun"
)

// The ways to our API over the physical network, shared with the app's own
// requests (ApiRoute.kt, which keeps the same rules and the same file).
//
// The API has a second address, the mirror: the same server behind Yandex
// Cloud CDN (the bot's TURN-DEPLOY.md, in service since 2026-12-05), whose
// edges a whitelist that drops the API's own address may let through. Its
// host name is kept masked with the built-in DNS tunnel (dnstun.BuiltinMirror),
// so that neither the source nor strings(1) of the library names it, and the
// log lines say "<mirror>" (dnstun.RedactMirror, in AndroidLogger); the app asks for it through
// wgApiMirrorHost. A direct
// request goes to the API's address, then to the mirror, and only then through
// the DNS tunnel. Only no answer at all moves on: an answer from either address
// (401, 429, 503, …) is the server's word, the other would say the same.
//
// When the API's own address gets no answer over the physical network, the
// phone remembers it (apiRouteFileName, beside the other state) and puts the
// mirror first for apiMirrorFirstFor: a whitelist that drops the address once
// drops it on the next request too, and each such request would wait
// serverCredsDirectTimeout for nothing first (the user's call, 2026-12-05).
// The mark lapses on its own, after which the API's address is asked first
// again once; an answer from it, whatever it says, lifts the mark at once.

const (
	apiPrimaryBase = "https://key.shadowgate.online"

	apiRouteFileName    = "api_route.json"
	apiRouteFileVersion = 1
)

// apiMirrorFirstFor is how long one failure of the API's own address puts the
// mirror first: ApiRoute.MIRROR_FIRST_MS in the app. A day: a phone that left
// the whitelisted network pays one more direct wait a day, not one per request.
var apiMirrorFirstFor = 24 * time.Hour

// apiWay is one way to the API over the physical network.
type apiWay int

const (
	apiWayPrimary apiWay = iota
	apiWayMirror
)

// base is the way's https origin; "" for the mirror when the library has
// none built in, and the way is then skipped.
func (w apiWay) base() string {
	if w == apiWayMirror {
		return apiMirrorBase()
	}
	return apiPrimaryBase
}

// apiMirrorBase is the mirror's https origin, "" without one.
func apiMirrorBase() string {
	host, err := dnstun.BuiltinMirror()
	if err != nil {
		return ""
	}
	return "https://" + host
}

// wgApiMirrorHost hands the app the mirror's host name (ApiRoute), "" when
// none is built in. The caller frees the string.
//
//export wgApiMirrorHost
func wgApiMirrorHost() *C.char {
	host, err := dnstun.BuiltinMirror()
	if err != nil {
		host = ""
	}
	return C.CString(host)
}

func (w apiWay) String() string {
	if w == apiWayMirror {
		return "mirror"
	}
	return "direct"
}

// apiDirectWays is the order to ask the API in over the physical network:
// the API's address, then the mirror, or the mirror first while it is marked
// (mirrorFirst). A debug override (apiOverrideFromLines) takes the API's
// address out ("mirror") or both ("dnstun", the DNS tunnel alone), the latter
// only while our tunnel is down: the DNS tunnel is never asked with it up, and
// the request would have no way at all.
func apiDirectWays(mirrorFirst bool, override string, ourTunnelUp bool) []apiWay {
	switch {
	case override == "dnstun" && !ourTunnelUp:
		return nil
	case override == "mirror":
		return []apiWay{apiWayMirror}
	case mirrorFirst:
		return []apiWay{apiWayMirror, apiWayPrimary}
	default:
		return []apiWay{apiWayPrimary, apiWayMirror}
	}
}

// apiOverrideFromLines reads `api=` out of a debug build's files/ab.txt (the
// app's BenchOverrides): "mirror" or "dnstun", "" for anything else.
func apiOverrideFromLines(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), "=")
		if !ok || strings.TrimSpace(key) != "api" {
			continue
		}
		switch v := strings.TrimSpace(value); v {
		case "mirror", "dnstun":
			return v
		}
	}
	return ""
}

type apiRouteFile struct {
	Version         int   `json:"v"`
	PrimaryFailedMs int64 `json:"primary_failed_ms"` // Unix milliseconds
}

func apiRoutePath() string {
	dir := stateDirPath()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, apiRouteFileName)
}

// apiMirrorFirst says whether the mirror goes first at now: the API's own
// address got no answer less than apiMirrorFirstFor ago. A mark from the
// future (the clock was moved back) does not count. Missing or unreadable, the
// file puts nothing first.
func apiMirrorFirst(now time.Time) bool {
	path := apiRoutePath()
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var f apiRouteFile
	if json.Unmarshal(data, &f) != nil || f.Version != apiRouteFileVersion || f.PrimaryFailedMs <= 0 {
		return false
	}
	age := now.Sub(time.UnixMilli(f.PrimaryFailedMs))
	return age >= 0 && age < apiMirrorFirstFor
}

// apiRouteWrite keeps this process's writers of the file apart: a start's
// groups fetch at once and hit the same failure together, and replaceFile's one
// temp name let the second rename find nothing (seen on the Pixel, 2026-12-05).
// The app writes through a temp file of its own name.
var apiRouteWrite sync.Mutex

// apiNotePrimary records what the API's own address did over the physical
// network: no answer marks the mirror first from now, an answer lifts the mark.
// Only the physical network counts: a request through our tunnel says nothing
// about what a whitelist lets through.
func apiNotePrimary(answered bool, now time.Time) {
	lifted, err := apiWriteMark(answered, now)
	switch {
	case err != nil:
		turnLog("[API] mirror-first mark not saved: %v", err)
	case lifted:
		turnLog("[API] the API's own address answered: no longer the mirror first")
	}
}

// apiWriteMark writes the mark (answered false) or removes it, lifted saying
// that there was one to remove. Nothing without a state dir.
func apiWriteMark(answered bool, now time.Time) (lifted bool, err error) {
	path := apiRoutePath()
	if path == "" {
		return false, nil
	}
	apiRouteWrite.Lock()
	defer apiRouteWrite.Unlock()
	if answered {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	data, _ := json.Marshal(apiRouteFile{Version: apiRouteFileVersion, PrimaryFailedMs: now.UnixMilli()})
	return false, replaceFile(path, data)
}
