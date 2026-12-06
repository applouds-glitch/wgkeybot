/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "sync"

// Where a credential came from, for the rules that differ by it (2026-12-06).
// Since VK Teams went first (vk_teams.go), one start can hold a guest's
// credential in one slot and our server's in another, so the start's mode no
// longer says which a given credential is:
//
//   - our server's keeps its own relays only, never the config's extras
//     (startExtraRelays, the user's call of 2026-12-05), and is kept on a 486
//     our own allocations explain (keepServerCredsOnQuota);
//   - a Teams guest's rotates on such a 486 like VK's: another guest costs the
//     server nothing.
//
// Known by username: noted where a fetch succeeds and where the creds store
// reads one back (TurnCredentials.Origin, the file's "origin").
const (
	credOriginVK     = ""
	credOriginTeams  = "teams"
	credOriginServer = "server"
)

var credOrigins sync.Map // username → origin

func noteCredOrigin(user, origin string) {
	if user == "" {
		return
	}
	if origin == credOriginVK {
		credOrigins.Delete(user)
		return
	}
	credOrigins.Store(user, origin)
}

func credOriginOf(user string) string {
	if v, ok := credOrigins.Load(user); ok {
		return v.(string)
	}
	return credOriginVK
}

func isTeamsCred(user string) bool  { return credOriginOf(user) == credOriginTeams }
func isServerCred(user string) bool { return credOriginOf(user) == credOriginServer }
