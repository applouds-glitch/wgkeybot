/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

// Closing Xray's outgoing sockets after a long sleep of the device (ported
// from the iOS client's freeze.go, 2026-12-13; the user's call). A VLESS
// session holds no wakelock (GoBackend.bringUpXray, since 2026-12-12), so with
// the screen off the CPU suspends for minutes at a time. After a long sleep
// the server or a NAT on the way may have dropped Xray's connections — above
// all the one long-lived XHTTP HTTP/2 connection that carries every proxied
// stream — and Xray finds out only through HTTP/2's health check:
// ReadIdleTimeout 45 s (Xray's ChromeH2KeepAlivePeriod) and a 15 s ping
// timeout, both timers on the monotonic clock, which did not move while the
// device slept: after wake they still want up to their full length of awake
// time, and the VPN can look dead for up to a minute. Over HTTP/3 it may be
// worse: quic-go's idle timeout is 300 s by default (Xray's ConnIdleTimeout),
// while a UDP NAT binding commonly lasts 30 s to 2 min without traffic. So
// after a gap of at least freezeThreshold the sockets of Xray's system dialer
// are closed the way a network change closes them (SetNetwork) and Xray dials
// again at once. After a shorter one only the connections that prove dead are
// closed (stall.go). (Happ on iOS restarts its
// whole core on every sleep and wake, "pauseOnSleep"; we do less.)
//
// Clocks. Go's monotonic clock on Linux is CLOCK_MONOTONIC, which stops while
// the device is suspended (CLOCK_BOOTTIME would not); the wall clock
// (CLOCK_REALTIME) goes on. Tickers and timers run on the monotonic clock, so
// the detector cannot measure with them, nor with time.Since or Sub on two
// time.Now() readings (those use the monotonic part too and would miss every
// suspend); it compares wall-clock readings stripped of it (UnixNano) between
// two consecutive ticks. That catches both kinds of gap:
//   - device suspended: the ticker stands still with the monotonic clock and
//     fires on wake after what was left of its period (at most freezeTick) —
//     the wall gap is the sleep plus that;
//   - process stopped while the device stays awake: the ticker is overdue and
//     fires at once (missed ticks are dropped, not queued) — the wall gap is
//     the stop.
//
// What the wall clock does on its own:
//   - set backwards (by hand or by NTP; a time zone change does not move it,
//     UnixNano is UTC): the gap is negative; nothing happens, nothing
//     underflows, and the next gap is measured from the new reading. A real
//     sleep inside that same tick is missed.
//   - stepped forward by at least freezeThreshold (by hand, or the network
//     time after a long time without one): indistinguishable from a sleep;
//     one needless sweep, accepted — it costs what a network change costs.
//
// Short sleep cycles. Only consecutive ticks are compared: gaps never add up
// across ticks, so a hundred 0.5 s sleeps an hour do nothing. Within one tick
// they do add up, because the tick waits for freezeTick of awake time: the
// threshold is reached only if the process was awake less than freezeTick in
// freezeThreshold of wall time (here 3 s in 60 s, asleep 95% of the time) — by
// then HTTP/2's health check, counting awake time, has not looked at the
// connection either, so the sweep is what it is meant to be.
//
// A network change during the sleep: SetNetwork may sweep right after wake as
// well, before or after the detector's tick. Each sweep closes only conns of
// generations older than its own, and the freeze sweep only those that existed
// at the last tick before the gap (freezeSweep): conns dialed after both live
// on, and neither sweep triggers the other, so nothing loops.

import (
	"fmt"
	"sync"
	"time"
)

// freezeThreshold is the shortest wall-clock gap between two ticks that counts
// as a sleep worth a sweep. NOT measured on a device: chosen by reasoning, as
// on iOS. Below it the path's connections are most likely alive (TCP NAT idle
// times on mobile networks are minutes to hours, RFC 5382 asks for over 2 h; a
// CDN in front of the server keeps an idle HTTP/2 connection 60 s or more), so
// a sweep would only cost: every proxied stream is cut (a download, a call)
// and the next request pays one TCP+TLS handshake. At 60 s the dead-connection
// case costs as much as HTTP/2's health check takes to notice (45 s + 15 s of
// awake time), a UDP NAT binding (H3, hysteria) has likely expired, and what
// was in flight has stalled a minute already. A call keeps the CPU awake, so it
// rarely meets a gap this long. To be tuned on the device: the journal line
// gives each gap's length and how many conns it cut.
const freezeThreshold = 60 * time.Second

// freezeTick is the detector's period. A tick runs only while the CPU is awake
// (a Go timer never wakes a suspended device), so it costs nothing in sleep;
// it is also how long after wake the sweep may come at worst, and it bounds
// how many short sleeps can fit into one gap. Twenty times shorter than
// freezeThreshold: a tick delayed by load (a few seconds at most) never
// reaches it.
const freezeTick = 3 * time.Second

// freezeClock is the detector's view of time: its ticks and the wall clock,
// both replaceable in tests. handled, when set, runs after each tick has been
// dealt with (tests only).
type freezeClock struct {
	ticks   <-chan time.Time // nil: a time.Ticker of freezeTick
	now     func() int64     // nil: wallNow
	handled func()
}

// wallNow is the wall clock in nanoseconds since the epoch, without the
// monotonic reading time.Now() carries (UnixNano reads the wall part only).
func wallNow() int64 { return time.Now().UnixNano() }

var freeze struct {
	sync.Mutex
	stop chan struct{}
	done chan struct{}
}

// StartFreezeDetector starts the detector for the session that has just
// started; a second call while it runs does nothing.
func StartFreezeDetector() { startFreezeDetectorWith(freezeClock{}) }

// startFreezeDetectorWith starts the detector on c and returns the channel
// that is closed when its goroutine has ended; while one runs, it returns that
// one's channel and starts nothing.
func startFreezeDetectorWith(c freezeClock) <-chan struct{} {
	freeze.Lock()
	defer freeze.Unlock()
	if freeze.stop != nil {
		return freeze.done
	}
	if c.now == nil {
		c.now = wallNow
	}
	stop, done := make(chan struct{}), make(chan struct{})
	freeze.stop, freeze.done = stop, done
	go func() {
		defer close(done)
		if c.ticks == nil {
			t := time.NewTicker(freezeTick)
			defer t.Stop()
			c.ticks = t.C
		}
		watchFreezes(stop, c)
	}()
	return done
}

// StopFreezeDetector stops the detector and returns once its goroutine has
// ended; without one it does nothing.
func StopFreezeDetector() {
	freeze.Lock()
	defer freeze.Unlock()
	if freeze.stop == nil {
		return
	}
	close(freeze.stop)
	<-freeze.done
	freeze.stop, freeze.done = nil, nil
}

// watchFreezes compares the wall clock at each tick with the previous tick's
// and sweeps when the gap reaches freezeThreshold; from stallGap on it watches
// the connections that are left (stall.go). before is the connection
// generation at the previous tick: the conns that existed before the gap.
func watchFreezes(stop <-chan struct{}, c freezeClock) {
	prev := c.now()
	before := connGen.Load()
	var stalls stallWatch
	for {
		select {
		case <-stop:
			return
		case <-c.ticks:
		}
		now := c.now()
		gap := now - prev
		prev = now
		// A negative gap is the clock set back: nothing, and the next gap
		// counts from here.
		if gap >= int64(freezeThreshold) {
			freezeSweep(time.Duration(gap), before)
		}
		if gap >= int64(stallGap) {
			stalls.begin(time.Duration(gap))
		} else {
			stalls.tick()
		}
		before = connGen.Load()
		if c.handled != nil {
			c.handled()
		}
	}
}

// freezeSweep closes the conns of generation before and older, as SetNetwork
// does on a change: the generation moves under state's lock, so a dial still
// in flight from before the sleep is refused when it completes and Xray dials
// again, then closeStale closes the rest outside the lock. If the generation
// has moved since the previous tick, SetNetwork has swept in the meantime —
// after wake, as a rule — and closed every conn of before and older already;
// the conns dialed since are on the new network and stay, so nothing is done.
// (A change in the last freezeTick before the sleep is taken for one after it:
// conns dialed in those seconds are left to Xray's own checks.)
func freezeSweep(gap time.Duration, before uint64) {
	var sweep uint64
	state.Lock()
	if connGen.Load() == before {
		sweep = nextGenLocked()
	}
	state.Unlock()
	secs := int64(gap / time.Second)
	if sweep == 0 {
		if instanceActive() {
			logLine(fmt.Sprintf("asleep %d s, a network change has closed the connections already", secs))
		}
		return
	}
	closed := closeStale(sweep)
	if instanceActive() {
		logLine(fmt.Sprintf("asleep %d s, closed %d connection(s)", secs, closed))
	}
}
