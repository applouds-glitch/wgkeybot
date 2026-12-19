/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import "fmt"

// SetNetwork records the physical network Xray's sockets bind to now, by its
// Android network handle (0 = none), as wgSetNetwork reports it. Safe at any
// time, with or without an instance.
//
// When a network comes that is not the last one there was ("none" in between
// or not), every socket Xray's system dialer handed out on the old one is
// closed (closeStale), and a dial still in flight from before is closed when
// it completes (Dialer), so that Xray dials again at once, on the new network.
// The iOS client measured why on 2026-12-13, two runs, when they were left to
// fail on their own: Wi-Fi off → none → cellular, and the downlink stayed near
// zero for 20–27 s — the XHTTP HTTP/2 connection that carries every proxied
// stream stayed bound to the interface that went away, and Xray kept opening
// streams on it until its keepalive gave up. Back from cellular to Wi-Fi there
// is no stall (cellular stays up), but the old connections would go on over
// cellular; they are closed too.
//
// Nothing is closed:
//   - on "none": there is nothing to dial again on, and the network may come
//     back;
//   - on the first network of the process: nothing was dialed before it;
//   - when the same handle comes back after "none": the same Network object,
//     a Wi-Fi that blinked. Its TCP connections are still valid and resume
//     with the next retransmission; one the stack did drop fails with an
//     error at once, and Xray dials again by itself. The TURN path treats the
//     same blink the same way (noteNetworkState: no recycling).
//
// After the sweep the servers behind a balancer are measured anew
// (observatory.go).
//
// Android gives a network that was torn down and brought up again a new
// handle, so that is a new network here.
func SetNetwork(handle int64) {
	state.Lock()
	changed := handle != state.current
	state.current = handle
	var sweep uint64
	back := false
	if handle != 0 {
		if state.last != 0 {
			if handle != state.last {
				sweep = nextGenLocked()
			} else {
				back = changed
			}
		}
		state.last = handle
	}
	state.Unlock()
	if sweep != 0 {
		closed := closeStale(sweep)
		if instanceActive() || closed > 0 {
			logLine(fmt.Sprintf("network changed: closed %d connection(s)", closed))
		}
		recheckServers()
		return
	}
	if changed && instanceActive() {
		if back {
			logLine("network changed: the same network back, connections kept")
		} else if handle == 0 {
			logLine("network changed: none")
		}
	}
}
