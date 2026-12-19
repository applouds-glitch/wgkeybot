/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

// Connections that died in a sleep shorter than freezeThreshold (freeze.go).
// Such a sleep is no reason to close anything by itself: a phone in a pocket
// wakes many times an hour, nearly every connection survives, and each one
// closed costs its app a reconnect. But some are dead — a NAT or the server
// dropped them — and Xray learns it only from HTTP/2's health check, 15 s
// after wake at best, or from nothing at all for a direct connection.
// (Shadowrocket closes what was idle from before the sleep once it has lasted
// 5 s; this asks for evidence instead.) From the iOS client (09dfeed,
// 2026-12-18), with Linux's counters in place of Darwin's (stall_linux.go).
//
// So for stallWatchTicks after a sleep the kernel's own counters of each TCP
// connection are read at every tick, and one is closed only when it is shown
// to be dead: something sent waits for its acknowledgement, the kernel is
// sending it again, and over stallTicks in a row neither a byte has come in
// nor anything sent has moved on. An idle connection has nothing waiting and
// is left alone; so is a slow one, which gets an answer now and then, and one
// the other side holds back (a closed receive window).
//
// The counters are read from the socket, so no conn is wrapped. UDP has no
// such counters: H3 and hysteria sockets are closed by the long-sleep sweep
// and the network change only.

import (
	"fmt"
	"net"
	"time"
	"weak"
)

const (
	// stallGap is the shortest gap between two ticks that starts a watch: a
	// late tick under load may reach it too, which costs a few syscalls.
	stallGap = 2 * freezeTick
	// stallWatchTicks is how long a sleep is watched after: a minute.
	stallWatchTicks = 20
	// stallTicks in a row without an answer make a connection dead: 6 s.
	// NOT measured on a device. A radio coming up takes 1–2 s.
	stallTicks = 2
)

// tcpProgress is what the kernel knows of one TCP connection.
type tcpProgress struct {
	rx      uint64 // data bytes received
	sent    uint64 // how far sending has got: bytes sent once (Darwin) or acknowledged (Linux)
	resent  uint64 // segments sent again
	waiting uint32 // bytes in the send queue: not acknowledged, or not sent
	held    bool   // the other side's window takes no full segment
}

// readTCPProgress is a var so that a test can play a dead path, which the
// loopback interface has none of.
var readTCPProgress = tcpProgressOf

// stuck says whether nothing has moved from a to b while data waits.
func stuck(a, b tcpProgress) bool {
	return b.waiting > 0 && b.waiting >= a.waiting && !b.held && b.rx == a.rx && b.sent == a.sent
}

type stallMark struct {
	from  tcpProgress // the reading since which nothing has moved
	ticks int
}

// stallWatch belongs to the freeze detector's goroutine.
type stallWatch struct {
	left int
	gap  time.Duration
	seen map[weak.Pointer[net.TCPConn]]stallMark
}

// begin starts the watch after a sleep of gap. Readings from before it are
// dropped: silence through a sleep proves nothing.
func (w *stallWatch) begin(gap time.Duration) {
	w.left, w.gap, w.seen = stallWatchTicks, gap, nil
	w.tick()
}

// tick reads every connection and closes the dead ones.
func (w *stallWatch) tick() {
	if w.left == 0 {
		return
	}
	w.left--
	seen := make(map[weak.Pointer[net.TCPConn]]stallMark)
	closed := 0
	for key, c := range liveTCP() {
		p, ok := readTCPProgress(c)
		if !ok {
			continue
		}
		m, known := w.seen[key]
		if !known || !stuck(m.from, p) {
			seen[key] = stallMark{from: p}
			continue
		}
		m.ticks++
		if m.ticks >= stallTicks && p.resent > m.from.resent {
			forgetTCP(key)
			if c.Close() == nil {
				closed++
			}
			continue
		}
		seen[key] = m
	}
	w.seen = seen
	if w.left == 0 {
		w.seen = nil
	}
	if closed > 0 {
		stats.closed.Add(int64(closed))
		logLine(fmt.Sprintf("asleep %d s, closed %d connection(s) that answered nothing since",
			int64(w.gap/time.Second), closed))
	}
}

// liveTCP is the registry's TCP conns (conn_reset.go).
func liveTCP() map[weak.Pointer[net.TCPConn]]*net.TCPConn {
	conns.Lock()
	defer conns.Unlock()
	live := make(map[weak.Pointer[net.TCPConn]]*net.TCPConn, len(conns.tcp))
	for key := range conns.tcp {
		if c := key.Value(); c != nil {
			live[key] = c
		}
	}
	return live
}
