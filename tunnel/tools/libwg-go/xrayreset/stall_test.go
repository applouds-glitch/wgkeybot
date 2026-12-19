/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProgress plays the kernel's counters; a conn it does not know reads as
// a closed one.
type fakeProgress struct {
	sync.Mutex
	m map[*net.TCPConn]tcpProgress
}

func withFakeProgress(t *testing.T) *fakeProgress {
	t.Helper()
	f := &fakeProgress{m: map[*net.TCPConn]tcpProgress{}}
	prev := readTCPProgress
	readTCPProgress = func(c *net.TCPConn) (tcpProgress, bool) {
		f.Lock()
		defer f.Unlock()
		p, ok := f.m[c]
		return p, ok
	}
	// Runs after the detector has stopped (startFreezeHarness comes later).
	t.Cleanup(func() { readTCPProgress = prev })
	return f
}

// move changes a conn's counters by add.
func (f *fakeProgress) move(t *testing.T, c net.Conn, add func(*tcpProgress)) {
	t.Helper()
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("conn is %T", c)
	}
	f.Lock()
	defer f.Unlock()
	p := f.m[tcp]
	add(&p)
	f.m[tcp] = p
}

// After a short freeze only the connection that is shown to be dead is
// closed; every other kind of silence is left alone.
func TestStallClosesOnlyTheDead(t *testing.T) {
	addr := listenTCPHold(t)
	lines := freshNetwork(t)
	f := withFakeProgress(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}

	resend := func(p *tcpProgress) { p.waiting = 100; p.resent++ }
	kinds := []struct {
		name string
		step func(*tcpProgress) // what each tick brings
		dead bool
	}{
		{"dead", resend, true},
		{"dead, the app goes on writing", func(p *tcpProgress) { resend(p); p.waiting += uint32(p.resent) }, true},
		{"idle", func(*tcpProgress) {}, false},
		{"slow but answering", func(p *tcpProgress) { resend(p); p.rx++ }, false},
		{"uploading over a lossy path", func(p *tcpProgress) { resend(p); p.sent++ }, false},
		{"being acknowledged", func(p *tcpProgress) { p.resent++; p.waiting = uint32(1000 - p.resent) }, false},
		{"held back by the other side", func(p *tcpProgress) { resend(p); p.held = true }, false},
		{"waiting, nothing sent again yet", func(p *tcpProgress) { p.waiting = 100 }, false},
	}
	cs := make([]net.Conn, len(kinds))
	for i := range kinds {
		tcp, _ := dialBoth(t, d)
		cs[i] = tcp
		f.move(t, tcp, func(p *tcpProgress) { p.rx, p.sent, p.waiting = 1000, 1000, 100 })
	}
	f.move(t, cs[2], func(p *tcpProgress) { p.waiting = 0 })

	h := startFreezeHarness(t)
	tick := func(gap time.Duration) {
		for i, k := range kinds {
			f.move(t, cs[i], k.step)
		}
		h.tick(gap)
	}
	sweeps, closed := stats.sweeps.Load(), stats.closed.Load()
	tick(stallGap) // the freeze: the first reading
	for range stallTicks - 1 {
		tick(freezeTick)
	}
	for i, k := range kinds {
		if isClosed(t, cs[i]) {
			t.Fatalf("%s: closed before %d silent ticks", k.name, stallTicks)
		}
	}
	for range stallWatchTicks {
		tick(freezeTick)
	}
	for i, k := range kinds {
		if got := isClosed(t, cs[i]); got != k.dead {
			t.Errorf("%s: closed = %v, want %v", k.name, got, k.dead)
		}
	}
	if s := stats.sweeps.Load() - sweeps; s != 0 {
		t.Errorf("%d sweep(s), want none", s)
	}
	if n := stats.closed.Load() - closed; n != 2 {
		t.Errorf("reset_closed moved by %d, want 2", n)
	}
	if l := freezeLines(lines); len(l) != 1 || !strings.HasSuffix(l[0], "asleep 6 s, closed 2 connection(s) that answered nothing since") {
		t.Errorf("lines %q", l)
	}
}

// Nothing is watched without a freeze, nor once the watch is over; and a
// second freeze starts the count again.
func TestStallWatchBounds(t *testing.T) {
	addr := listenTCPHold(t)
	freshNetwork(t)
	f := withFakeProgress(t)
	c, _ := dialBoth(t, Dialer{Inner: fakeDialer{tcpAddr: addr}})
	resend := func(p *tcpProgress) { p.waiting = 100; p.resent++ }
	h := startFreezeHarness(t)
	tick := func(gap time.Duration) { f.move(t, c, resend); h.tick(gap) }

	for range 10 {
		tick(freezeTick)
	}
	if isClosed(t, c) {
		t.Fatal("closed with no freeze")
	}
	// Silent ticks never reach stallTicks between these freezes.
	for range 10 {
		tick(stallGap)
		for range stallTicks - 1 {
			tick(freezeTick)
		}
	}
	if isClosed(t, c) {
		t.Fatal("silence was counted across a freeze")
	}
	// Idle through the whole watch, dead only afterwards.
	f.move(t, c, func(p *tcpProgress) { p.waiting = 0 })
	h.tick(stallGap)
	for range stallWatchTicks {
		h.tick(freezeTick)
	}
	for range 10 {
		tick(freezeTick)
	}
	if isClosed(t, c) {
		t.Fatal("closed after the watch was over")
	}
}
