/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "C"

import (
	"sync"
)

// Whether our WireGuard tunnel is up, and the DNS servers it gives the system:
// for a request that is to go through the tunnel rather than past it.
//
// Our server's credentials are fetched while the tunnel is up (the renewal
// ahead of their end, a rotation after a relay refused one). The user's rule
// (2026-12-03): with the tunnel up, never the DNS tunnel; such a request goes
// through the tunnel itself, which reaches our API under a whitelist as long as
// the relays carry (server_creds.go). The app's own requests to the API go the
// same way (DnsTunnelFallback, Kotlin).
var ourTunnel struct {
	sync.Mutex
	up  bool
	dns []string // "host:port"; the config's DNS servers (wgSetTunnelDns)
}

// wgSetTunnelDns names the DNS servers of the tunnel about to come up (the
// config's, as GoBackend hands them to the VPN), comma-separated. Called before
// every wgTurnOn.
//
//export wgSetTunnelDns
func wgSetTunnelDns(dnsC *C.char) {
	setTunnelDNS(C.GoString(dnsC))
}

func setTunnelDNS(csv string) {
	servers := parseDNSServers(csv)
	ourTunnel.Lock()
	ourTunnel.dns = servers
	ourTunnel.Unlock()
}

// noteTunnelUp records that our tunnel came up (wgTurnOn) or that none is left
// (wgTurnOff).
func noteTunnelUp(up bool) {
	ourTunnel.Lock()
	changed := ourTunnel.up != up
	ourTunnel.up = up
	ourTunnel.Unlock()
	if changed && up {
		turnLog("[TUNNEL] WireGuard up")
	} else if changed {
		turnLog("[TUNNEL] WireGuard down")
	}
}

// ourTunnelPath reports whether our tunnel is up and, if so, the DNS servers a
// request through it resolves with: the config's, or tetherFallbackDNS for a
// config that names none — reached through the tunnel like any other address.
func ourTunnelPath() ([]string, bool) {
	ourTunnel.Lock()
	defer ourTunnel.Unlock()
	if !ourTunnel.up {
		return nil, false
	}
	if len(ourTunnel.dns) == 0 {
		return tetherFallbackDNS, true
	}
	return append([]string(nil), ourTunnel.dns...), true
}
