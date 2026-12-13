/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// freezeHarness drives the detector with ticks and a wall clock of its own.
type freezeHarness struct {
	t       *testing.T
	wall    atomic.Int64
	ticks   chan time.Time
	handled chan struct{}
	done    <-chan struct{}
}

// startFreezeHarness starts the detector on a fake clock and lets one tick
// through with no time passed, so that the detector has read the clock and
// the connection generation before the test moves either.
func startFreezeHarness(t *testing.T) *freezeHarness {
	t.Helper()
	h := &freezeHarness{t: t, ticks: make(chan time.Time), handled: make(chan struct{}, 1)}
	h.wall.Store(time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC).UnixNano())
	h.done = startFreezeDetectorWith(freezeClock{
		ticks:   h.ticks,
		now:     h.wall.Load,
		handled: func() { h.handled <- struct{}{} },
	})
	t.Cleanup(StopFreezeDetector)
	h.tick(0)
	return h
}

// tick moves the wall clock by d (negative: back) and returns once the
// detector has dealt with the tick.
func (h *freezeHarness) tick(d time.Duration) {
	h.t.Helper()
	h.wall.Add(int64(d))
	select {
	case h.ticks <- time.Time{}:
	case <-time.After(5 * time.Second):
		h.t.Fatal("the detector took no tick")
	}
	select {
	case <-h.handled:
	case <-time.After(5 * time.Second):
		h.t.Fatal("the detector did not finish a tick")
	}
}

func freezeRunning() bool {
	freeze.Lock()
	defer freeze.Unlock()
	return freeze.stop != nil
}

func freezeLines(lines *[]string) []string {
	var out []string
	for _, l := range *lines {
		if strings.HasPrefix(l, "asleep ") {
			out = append(out, l)
		}
	}
	return out
}

// Gaps below the threshold do nothing, however many come in a row and however
// much wall time they add up to.
func TestFreezeShortGapsDoNothing(t *testing.T) {
	addr := listenTCPHold(t)
	lines := freshNetwork(t)
	tcp, udp := dialBoth(t, Dialer{Inner: fakeDialer{tcpAddr: addr}})
	sweeps := stats.sweeps.Load()

	h := startFreezeHarness(t)
	for range 50 {
		h.tick(freezeTick)
	}
	for range 50 {
		h.tick(freezeThreshold - time.Nanosecond) // 50 min in all
	}
	if s := stats.sweeps.Load() - sweeps; s != 0 {
		t.Fatalf("%d sweep(s) on short gaps", s)
	}
	if isClosed(t, tcp) || isClosed(t, udp) {
		t.Fatal("conns closed on short gaps")
	}
	if l := freezeLines(lines); len(l) != 0 {
		t.Errorf("freeze lines on short gaps: %q", l)
	}
}

// A gap of the threshold sweeps once: TCP and UDP conns of before are closed,
// a Read blocked on each returns, the line names the gap and the count; a
// conn dialed after it, and the ticks after, are left alone.
func TestFreezeLongGapSweepsOnce(t *testing.T) {
	addr := listenTCPHold(t)
	lines := freshNetwork(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}
	tcp, udp := dialBoth(t, d)
	sweeps, closedBefore := stats.sweeps.Load(), stats.closed.Load()

	errs := make(chan error, 2)
	for _, c := range []net.Conn{tcp, udp} {
		go func() {
			_, err := c.Read(make([]byte, 16))
			errs <- err
		}()
	}

	h := startFreezeHarness(t)
	h.tick(freezeTick)
	h.tick(freezeThreshold)
	for range 2 {
		select {
		case err := <-errs:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("blocked read returned %v, want net.ErrClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a blocked read did not return after the freeze sweep")
		}
	}
	if s := stats.sweeps.Load() - sweeps; s != 1 {
		t.Fatalf("%d sweep(s), want 1", s)
	}
	closed := stats.closed.Load() - closedBefore
	if closed < 2 {
		t.Errorf("reset_closed moved by %d, want at least 2", closed)
	}

	newTCP, newUDP := dialBoth(t, d)
	for range 20 {
		h.tick(freezeTick)
	}
	if s := stats.sweeps.Load() - sweeps; s != 1 {
		t.Fatalf("%d sweep(s) after the ticks that followed, want 1", s)
	}
	if isClosed(t, newTCP) || isClosed(t, newUDP) {
		t.Error("a conn dialed after the freeze sweep was closed")
	}
	want := fmt.Sprintf("asleep %d s, closed %d connection(s)", int(freezeThreshold/time.Second), closed)
	if l := freezeLines(lines); len(l) != 1 || !strings.HasSuffix(l[0], want) {
		t.Errorf("freeze lines %q, want one ending %q", l, want)
	}
}

// A dial in flight across the freeze — begun before the sweep, done after —
// is closed and refused, as after a network change; the next one goes
// through.
func TestFreezeRefusesALateDial(t *testing.T) {
	addr := listenTCPHold(t)
	freshNetwork(t)
	h := startFreezeHarness(t)
	for _, dest := range []xnet.Destination{tcpDest, udpDest} {
		var late net.Conn
		inner := recordingDialer{inner: fakeDialer{tcpAddr: addr}, last: &late,
			after: func() { h.tick(freezeThreshold + time.Minute) }}
		c, err := (Dialer{Inner: inner}).Dial(context.Background(), nil, dest, nil)
		if !errors.Is(err, ErrNetworkChanged) || c != nil {
			t.Fatalf("%v: late dial = %v, %v; want nil, ErrNetworkChanged", dest.Network, c, err)
		}
		if late == nil || !isClosed(t, late) {
			t.Fatalf("%v: the late conn is open", dest.Network)
		}
	}
	c, err := (Dialer{Inner: fakeDialer{tcpAddr: addr}}).Dial(context.Background(), nil, tcpDest, nil)
	if err != nil {
		t.Fatalf("dial after the freeze: %v", err)
	}
	c.Close()
}

// The wall clock set back does nothing, and the next gap counts from the new
// reading: no underflow into a huge gap, no sweep.
func TestFreezeClockSetBackDoesNothing(t *testing.T) {
	addr := listenTCPHold(t)
	freshNetwork(t)
	tcp, udp := dialBoth(t, Dialer{Inner: fakeDialer{tcpAddr: addr}})
	sweeps := stats.sweeps.Load()

	h := startFreezeHarness(t)
	h.tick(-time.Hour)
	h.tick(freezeTick)
	h.tick(-24 * time.Hour)
	h.tick(-time.Nanosecond)
	h.tick(freezeTick)
	if s := stats.sweeps.Load() - sweeps; s != 0 {
		t.Fatalf("%d sweep(s) after the clock was set back", s)
	}
	if isClosed(t, tcp) || isClosed(t, udp) {
		t.Fatal("conns closed after the clock was set back")
	}
}

// Start and Stop: a second Start runs no second goroutine, Stop ends the one
// there is before it returns, a second Stop does nothing, and the detector
// starts again after. The same for the real ticker.
func TestFreezeDetectorStartStop(t *testing.T) {
	ticks := make(chan time.Time)
	c := freezeClock{ticks: ticks, now: func() int64 { return 0 }}
	d1 := startFreezeDetectorWith(c)
	if d2 := startFreezeDetectorWith(c); d2 != d1 {
		t.Fatal("a second start started another detector")
	}
	StopFreezeDetector()
	select {
	case <-d1:
	default:
		t.Fatal("the detector's goroutine is alive after Stop returned")
	}
	if freezeRunning() {
		t.Fatal("the detector is recorded as running after Stop")
	}
	StopFreezeDetector()

	d3 := startFreezeDetectorWith(c)
	if d3 == d1 {
		t.Fatal("a start after Stop returned the old detector")
	}
	StopFreezeDetector()
	select {
	case <-d3:
	default:
		t.Fatal("the restarted detector's goroutine is alive after Stop")
	}

	StartFreezeDetector()
	freeze.Lock()
	prod := freeze.done
	freeze.Unlock()
	StartFreezeDetector()
	StopFreezeDetector()
	select {
	case <-prod:
	default:
		t.Fatal("the real ticker's goroutine is alive after Stop")
	}
	StopFreezeDetector()
}

// A freeze sweep followed at once by SetNetwork's: the first closes what was
// there before the freeze, the second what was dialed on the old network in
// between, and a conn dialed after both lives on.
func TestFreezeThenNetworkChange(t *testing.T) {
	addr := listenTCPHold(t)
	freshNetwork(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}
	SetNetwork(501)
	oldTCP, oldUDP := dialBoth(t, d)
	sweeps := stats.sweeps.Load()

	h := startFreezeHarness(t)
	h.tick(2 * freezeThreshold)
	if !isClosed(t, oldTCP) || !isClosed(t, oldUDP) {
		t.Fatal("conns from before the freeze are open")
	}
	midTCP, midUDP := dialBoth(t, d) // still on the old network
	SetNetwork(502)
	if !isClosed(t, midTCP) || !isClosed(t, midUDP) {
		t.Fatal("conns dialed on the old network after the freeze sweep are open")
	}
	newTCP, newUDP := dialBoth(t, d)
	for range 5 {
		h.tick(freezeTick)
	}
	if s := stats.sweeps.Load() - sweeps; s != 2 {
		t.Errorf("%d sweep(s), want 2", s)
	}
	if isClosed(t, newTCP) || isClosed(t, newUDP) {
		t.Error("a conn dialed after both sweeps was closed")
	}
}

// SetNetwork's sweep first, the detector's tick after: the network change has
// closed everything from before the freeze; the conns dialed since are on the
// new network and the freeze sweep leaves them alone.
func TestNetworkChangeThenFreeze(t *testing.T) {
	addr := listenTCPHold(t)
	lines := freshNetwork(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}
	SetNetwork(601)
	oldTCP, oldUDP := dialBoth(t, d)
	sweeps := stats.sweeps.Load()

	h := startFreezeHarness(t)
	SetNetwork(602) // on wake, before the detector's tick
	if !isClosed(t, oldTCP) || !isClosed(t, oldUDP) {
		t.Fatal("conns of the network left are open")
	}
	newTCP, newUDP := dialBoth(t, d)
	h.tick(2 * freezeThreshold)
	h.tick(freezeTick)
	if s := stats.sweeps.Load() - sweeps; s != 1 {
		t.Errorf("%d sweep(s), want 1 (SetNetwork's)", s)
	}
	if isClosed(t, newTCP) || isClosed(t, newUDP) {
		t.Error("the freeze sweep closed a conn dialed on the new network")
	}
	want := fmt.Sprintf("asleep %d s, a network change has closed the connections already",
		int(2*freezeThreshold/time.Second))
	if l := freezeLines(lines); len(l) != 1 || !strings.HasSuffix(l[0], want) {
		t.Errorf("freeze lines %q, want one ending %q", l, want)
	}
}
