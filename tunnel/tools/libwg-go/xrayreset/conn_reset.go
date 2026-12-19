/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

// Package xrayreset closes Xray's outgoing sockets when they can no longer
// carry anything: after a move to another physical network (SetNetwork) and
// after a long sleep of the device (freeze.go). Every socket Xray dials is
// protected and bound to the network it was dialed on (xrayDialerControl,
// wgProtectSocketDirect); once that network is left the socket can never
// carry another byte, yet Xray keeps using it — above all the one long-lived
// XHTTP connection that carries every proxied stream — until a keepalive or a
// read timeout gives up on it. Closing it makes Xray dial again at once, on
// the new network.
//
// Ported from the iOS client (pkg/xray conn_reset.go, network.go, freeze.go,
// 2026-12-13), the same Xray-core version, with the network named by
// Android's network handle (wgSetNetwork) instead of iOS's identity and
// interface index. Pure Go: the tests run on any host.
//
// What is covered: every conn Xray's default system dialer hands out — TCP
// (*net.TCPConn) and UDP (the *net.UDPConn inside the *net.PacketConnWrapper),
// whoever asked for it: outbounds, XHTTP over HTTP/2 and HTTP/3, hysteria,
// wireguard, the "+local" TCP and DoH name servers. What is not: sockets Xray
// opens without its system dialer (localdns's queries, DNS over QUIC, the
// xicmp mask, listeners).
package xrayreset

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// ErrNetworkChanged is what Dialer returns for a socket whose dial began
// before a sweep and ended after it: it is closed, not handed out.
var ErrNetworkChanged = errors.New("the physical network changed while dialing")

// connGen moves at every sweep, always through nextGenLocked, under state's
// lock. A dial reads it before its socket is bound; a sweep moves it before it
// closes anything.
var connGen atomic.Uint64

// state orders the sweeps of SetNetwork and of the freeze detector: a freeze
// sweep's "has a network change swept since the last tick?" check and its own
// move of connGen are one step against SetNetwork's.
var state struct {
	sync.Mutex
	current int64 // the network handle as last reported; 0 = none
	// last is the last network that was not "none": what the sockets alive
	// now were dialed on. 0 until the first one.
	last int64
}

// nextGenLocked moves connGen and returns the new generation, which the
// caller passes to closeStale once it has let go of state's lock. The move
// alone is what refuses a dial still in flight from before (registerConn).
func nextGenLocked() uint64 {
	return connGen.Add(1)
}

// conns are the live sockets the system dialer handed out, by weak pointer
// (they keep nothing alive), each with the generation its dial began in. An
// entry goes when its conn is collected (runtime.AddCleanup) or swept; a
// closed conn Xray still references stays until Xray lets go of it, so the
// registry is never larger than the conn objects Xray itself holds.
//
// UDP is held by the *net.UDPConn inside the wrapper: XHTTP/H3, hysteria and
// FinalMask unwrap it and drop the wrapper, which would leave the entry dead
// while the socket lives on.
var conns struct {
	sync.Mutex
	tcp map[weak.Pointer[net.TCPConn]]uint64
	udp map[weak.Pointer[net.UDPConn]]uint64
}

// stats are the sweeps of a network change and of a long sleep together, and
// the conns they closed.
var stats struct {
	sweeps, closed atomic.Int64
}

// Stats reports how many sweeps ran, how many conns they closed, and how many
// conns the registry follows now.
func Stats() (sweeps, closed int64, tracked int) {
	conns.Lock()
	tracked = len(conns.tcp) + len(conns.udp)
	conns.Unlock()
	return stats.sweeps.Load(), stats.closed.Load(), tracked
}

// Dialer sits innermost, right in front of Xray's default system dialer: it
// returns exactly the conn the inner dialer returned — the same value, never a
// wrapper, since Xray type-switches on it (XHTTP/H3, hysteria and FinalMask
// unwrap the UDP wrapper) — and records it for the sweep.
type Dialer struct {
	Inner internet.SystemDialer
}

func (d Dialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	gen := connGen.Load()
	conn, err := d.Inner.Dial(ctx, src, dest, sockopt)
	if err != nil {
		return conn, err
	}
	if !registerConn(conn, gen) {
		_ = conn.Close()
		return nil, ErrNetworkChanged
	}
	return conn, nil
}

func (d Dialer) DestIpAddress() net.IP { return d.Inner.DestIpAddress() }

// registerConn records conn as dialed in generation gen. It reports false,
// recording nothing, when a sweep ran since gen: the socket is bound to the
// network that was left (or was dialed before the sleep) and the sweep has
// already passed it by. The check and the insert are one step under conns'
// lock, and a sweep takes that lock only after moving connGen, so no conn of
// an old generation escapes both.
//
// On Android the bind moves in jni.c before Go hears of the new network, so a
// dial that read the old generation may have bound to the new network already
// and still be refused: one needless redial, never a dead socket kept.
func registerConn(conn net.Conn, gen uint64) bool {
	var tcp *net.TCPConn
	var udp *net.UDPConn
	switch c := conn.(type) {
	case *net.TCPConn:
		tcp = c
	case *xnet.PacketConnWrapper:
		udp, _ = c.PacketConn.(*net.UDPConn)
	}
	conns.Lock()
	if connGen.Load() != gen {
		conns.Unlock()
		return false
	}
	switch {
	case tcp != nil:
		if conns.tcp == nil {
			conns.tcp = make(map[weak.Pointer[net.TCPConn]]uint64)
		}
		key := weak.Make(tcp)
		conns.tcp[key] = gen
		conns.Unlock()
		runtime.AddCleanup(tcp, forgetTCP, key)
	case udp != nil:
		if conns.udp == nil {
			conns.udp = make(map[weak.Pointer[net.UDPConn]]uint64)
		}
		key := weak.Make(udp)
		conns.udp[key] = gen
		conns.Unlock()
		runtime.AddCleanup(udp, forgetUDP, key)
	default:
		// Not a shape Xray's default dialer returns: let out, not followed.
		conns.Unlock()
	}
	return true
}

func forgetTCP(key weak.Pointer[net.TCPConn]) {
	conns.Lock()
	delete(conns.tcp, key)
	conns.Unlock()
}

func forgetUDP(key weak.Pointer[net.UDPConn]) {
	conns.Lock()
	delete(conns.udp, key)
	conns.Unlock()
}

// closeStale closes every recorded conn dialed before generation gen and
// forgets it; conns of gen and later stay. The conns are collected under the
// lock and closed outside it; Close is safe against Xray using the conn at the
// same moment, and a Read or Write blocked on it returns. It returns how many
// it closed — a conn Xray had closed already is forgotten but not counted.
func closeStale(gen uint64) int {
	var tcps []*net.TCPConn
	var udps []*net.UDPConn
	conns.Lock()
	for key, g := range conns.tcp {
		if g >= gen {
			continue
		}
		delete(conns.tcp, key)
		if c := key.Value(); c != nil {
			tcps = append(tcps, c)
		}
	}
	for key, g := range conns.udp {
		if g >= gen {
			continue
		}
		delete(conns.udp, key)
		if c := key.Value(); c != nil {
			udps = append(udps, c)
		}
	}
	conns.Unlock()
	closed := 0
	for _, c := range tcps {
		if c.Close() == nil {
			closed++
		}
	}
	for _, c := range udps {
		if c.Close() == nil {
			closed++
		}
	}
	stats.sweeps.Add(1)
	stats.closed.Add(int64(closed))
	return closed
}

// CloseAll closes every conn handed out so far and returns how many: for the
// stop of an instance. Closing the instance does not close the HTTP/2 and QUIC
// connections XHTTP keeps in a map for the life of the process
// (globalDialerMap in splithttp); after a server switch without a disconnect
// they would stay open, to the server just left, until they idle out (300 s).
// A dial still in flight is refused when it completes, as after any sweep.
// From the iOS client (27d7d83, 2026-12-18).
func CloseAll() int {
	state.Lock()
	sweep := nextGenLocked()
	state.Unlock()
	return closeStale(sweep)
}

// ── what the package tells its host ──────────────────────────────────────────

var (
	logger atomic.Pointer[func(string)]
	active atomic.Pointer[func() bool]
)

// SetLogger sets where the package's lines go (nil: nowhere). Its lines carry
// counts and durations only: no address, no handle.
func SetLogger(f func(string)) {
	if f == nil {
		logger.Store(nil)
		return
	}
	logger.Store(&f)
}

// SetActive tells the package whether an Xray instance runs (nil: never): a
// sweep that closed nothing outside one is not worth a line.
func SetActive(f func() bool) {
	if f == nil {
		active.Store(nil)
		return
	}
	active.Store(&f)
}

func logLine(line string) {
	if f := logger.Load(); f != nil {
		(*f)(line)
	}
}

func instanceActive() bool {
	f := active.Load()
	return f != nil && (*f)()
}
