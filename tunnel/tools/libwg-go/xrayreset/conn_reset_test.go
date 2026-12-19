/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	tcpDest = xnet.TCPDestination(xnet.LocalHostIP, 443)
	udpDest = xnet.UDPDestination(xnet.LocalHostIP, 53)
)

// listenTCPHold accepts connections and keeps them open, silent, until the
// test ends: a Read on the client side blocks until the client conn closes.
func listenTCPHold(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return l.Addr().String()
}

// freshNetwork starts a test from a process that has seen no network, and
// puts the previous state back afterwards. Log lines are collected, and an
// instance counts as running.
func freshNetwork(t *testing.T) *[]string {
	t.Helper()
	state.Lock()
	current, last := state.current, state.last
	state.current, state.last = 0, 0
	state.Unlock()
	var mu sync.Mutex
	var lines []string
	SetLogger(func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	})
	SetActive(func() bool { return true })
	t.Cleanup(func() {
		SetLogger(nil)
		SetActive(nil)
		state.Lock()
		state.current, state.last = current, last
		state.Unlock()
	})
	return &lines
}

// isClosed tells a conn closed on our side from an open one that has nothing
// to read.
func isClosed(t *testing.T, c net.Conn) bool {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		return errors.Is(err, net.ErrClosed)
	}
	_, err := c.Read(make([]byte, 1))
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read on an open conn: %v", err)
	}
	return false
}

func dialBoth(t *testing.T, d internet.SystemDialer) (tcp, udp net.Conn) {
	t.Helper()
	tcp, err := d.Dial(context.Background(), nil, tcpDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	udp, err = d.Dial(context.Background(), nil, udpDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close(); udp.Close() })
	return tcp, udp
}

// recordingDialer remembers the last conn its inner dialer returned and can
// run a hook between the inner dial and its return.
type recordingDialer struct {
	inner internet.SystemDialer
	last  *net.Conn
	after func()
}

func (d recordingDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	c, err := d.inner.Dial(ctx, src, dest, sockopt)
	if d.last != nil {
		*d.last = c
	}
	if d.after != nil {
		d.after()
	}
	return c, err
}

func (recordingDialer) DestIpAddress() net.IP { return nil }

// fakeDialer dials the test's TCP listener, and for UDP a local socket in the
// wrapper Xray's default dialer returns.
type fakeDialer struct {
	tcpAddr string
	fail    bool
}

func (d fakeDialer) Dial(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	if d.fail {
		return nil, errors.New("refused")
	}
	if dest.Network == xnet.Network_UDP {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return &xnet.PacketConnWrapper{PacketConn: pc, Dest: pc.LocalAddr()}, nil
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.tcpAddr)
}

func (fakeDialer) DestIpAddress() net.IP { return nil }

// The dialer hands out the very value it got — same dynamic type, same
// pointer: Xray type-switches on it.
func TestResettingDialerReturnsTheSameConn(t *testing.T) {
	addr := listenTCPHold(t)
	var last net.Conn
	inner := recordingDialer{inner: fakeDialer{tcpAddr: addr}, last: &last}
	chain := Dialer{Inner: inner}
	for _, dest := range []xnet.Destination{tcpDest, udpDest} {
		got, err := chain.Dial(context.Background(), nil, dest, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got != last {
			t.Errorf("%v: got %T %p, inner returned %T %p", dest.Network, got, got, last, last)
		}
		switch dest.Network {
		case xnet.Network_TCP:
			if _, ok := got.(*net.TCPConn); !ok {
				t.Errorf("TCP conn is %T, not *net.TCPConn", got)
			}
		case xnet.Network_UDP:
			w, ok := got.(*xnet.PacketConnWrapper)
			if !ok {
				t.Fatalf("UDP conn is %T, not *net.PacketConnWrapper", got)
			}
			if _, ok := w.PacketConn.(*net.UDPConn); !ok {
				t.Errorf("wrapped %T, not *net.UDPConn", w.PacketConn)
			}
		}
		got.Close()
	}
	if _, err := (Dialer{Inner: fakeDialer{fail: true}}).Dial(context.Background(), nil, tcpDest, nil); err == nil {
		t.Error("a failing dial succeeded")
	}
}

// connKeys are the registry keys of a TCP conn and of the socket inside a
// UDP wrapper, as registerConn makes them.
func connKeys(t *testing.T, tcp, udp net.Conn) (weak.Pointer[net.TCPConn], weak.Pointer[net.UDPConn]) {
	t.Helper()
	tc, ok := tcp.(*net.TCPConn)
	if !ok {
		t.Fatalf("TCP conn is %T", tcp)
	}
	w, ok := udp.(*xnet.PacketConnWrapper)
	if !ok {
		t.Fatalf("UDP conn is %T", udp)
	}
	uc, ok := w.PacketConn.(*net.UDPConn)
	if !ok {
		t.Fatalf("UDP socket is %T", w.PacketConn)
	}
	return weak.Make(tc), weak.Make(uc)
}

// trackedKeys counts which of the keys the registry holds.
func trackedKeys(tcps []weak.Pointer[net.TCPConn], udps []weak.Pointer[net.UDPConn]) int {
	conns.Lock()
	defer conns.Unlock()
	n := 0
	for _, k := range tcps {
		if _, ok := conns.tcp[k]; ok {
			n++
		}
	}
	for _, k := range udps {
		if _, ok := conns.udp[k]; ok {
			n++
		}
	}
	return n
}

// Conns are followed while referenced, closed or not, and forgotten when
// collected — the UDP one by its socket, also once the wrapper is dropped.
func TestRegistryTracksAndPrunes(t *testing.T) {
	addr := listenTCPHold(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}

	var tcpKeys []weak.Pointer[net.TCPConn]
	var udpKeys []weak.Pointer[net.UDPConn]
	var held []net.Conn
	var sockets []net.PacketConn // the UDP sockets alone, wrappers dropped
	func() {
		for range 3 {
			tcp, err := d.Dial(context.Background(), nil, tcpDest, nil)
			if err != nil {
				t.Fatal(err)
			}
			udp, err := d.Dial(context.Background(), nil, udpDest, nil)
			if err != nil {
				t.Fatal(err)
			}
			tk, uk := connKeys(t, tcp, udp)
			tcpKeys, udpKeys = append(tcpKeys, tk), append(udpKeys, uk)
			held = append(held, tcp)
			sockets = append(sockets, udp.(*xnet.PacketConnWrapper).PacketConn)
		}
	}()
	if n := trackedKeys(tcpKeys, udpKeys); n != 6 {
		t.Fatalf("tracked %d of 6", n)
	}
	for _, c := range held {
		c.Close()
	}
	for _, s := range sockets {
		s.Close()
	}
	runtime.GC()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	if n := trackedKeys(tcpKeys, udpKeys); n != 6 {
		t.Errorf("tracked %d of 6 while still referenced (closed)", n)
	}
	runtime.KeepAlive(held)
	runtime.KeepAlive(sockets)

	held, sockets = nil, nil
	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		n := trackedKeys(tcpKeys, udpKeys)
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of 6 still tracked after collection", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A sweep closes the live TCP and UDP conns of earlier generations — a Read
// blocked on each returns — and leaves those of its own generation alone.
func TestCloseStaleUnblocksReads(t *testing.T) {
	addr := listenTCPHold(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}
	tcp, udp := dialBoth(t, d)
	closedBefore := stats.closed.Load()

	errs := make(chan error, 2)
	for _, c := range []net.Conn{tcp, udp} {
		go func() {
			_, err := c.Read(make([]byte, 16))
			errs <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)

	gen := connGen.Add(1)
	newTCP, newUDP := dialBoth(t, d) // dialed in the new generation
	if n := closeStale(gen); n < 2 {
		t.Errorf("closed %d, want at least 2", n)
	}
	for range 2 {
		select {
		case err := <-errs:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("blocked read returned %v, want net.ErrClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a blocked read did not return after the sweep")
		}
	}
	if isClosed(t, newTCP) || isClosed(t, newUDP) {
		t.Error("a conn of the new generation was closed")
	}
	if c := stats.closed.Load() - closedBefore; c < 2 {
		t.Errorf("reset_closed moved by %d, want at least 2", c)
	}
	// Swept conns are forgotten: a second sweep closes nothing of them.
	if n := closeStale(connGen.Add(1)); n != 2 {
		t.Errorf("second sweep closed %d, want 2 (the new generation's)", n)
	}
}

// SetNetwork sweeps only on a change to another network: not on "none", not
// on the first network, not when the same one comes back; across "none" to a
// different one it does.
func TestSetNetworkSweeps(t *testing.T) {
	addr := listenTCPHold(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: addr}}
	lines := freshNetwork(t)
	sweeps := stats.sweeps.Load()

	SetNetwork(101) // the first network
	if s := stats.sweeps.Load() - sweeps; s != 0 {
		t.Fatalf("%d sweep(s) on the first network", s)
	}
	tcp, udp := dialBoth(t, d)

	SetNetwork(0)   // Wi-Fi blinks…
	SetNetwork(101) // …and comes back
	SetNetwork(101) // a repeat
	if s := stats.sweeps.Load() - sweeps; s != 0 {
		t.Fatalf("%d sweep(s) on none and the same network back", s)
	}
	if isClosed(t, tcp) || isClosed(t, udp) {
		t.Fatal("conns closed when the same network came back")
	}

	SetNetwork(0)   // Wi-Fi gone…
	SetNetwork(202) // …cellular
	if s := stats.sweeps.Load() - sweeps; s != 1 {
		t.Fatalf("%d sweep(s) after none → another network, want 1", s)
	}
	if !isClosed(t, tcp) || !isClosed(t, udp) {
		t.Fatal("conns of the network left are open")
	}

	tcp2, udp2 := dialBoth(t, d)
	SetNetwork(303) // straight to another one, no "none" between
	if s := stats.sweeps.Load() - sweeps; s != 2 {
		t.Fatalf("%d sweep(s) after a direct move, want 2", s)
	}
	if !isClosed(t, tcp2) || !isClosed(t, udp2) {
		t.Fatal("conns of the second network are open")
	}

	// The sweep's line names the count, and nothing else.
	want := []string{
		"network changed: the same network back, connections kept",
		"network changed: none",
		"network changed: closed 2 connection(s)",
	}
	for _, w := range want {
		found := false
		for _, l := range *lines {
			if l == w {
				found = true
			}
		}
		if !found {
			t.Errorf("no line %q in %q", w, *lines)
		}
	}
}

// Without an instance (before Start, after Stop) the sweep runs all the same,
// silent when it closed nothing.
func TestSetNetworkSweepsWithoutInstance(t *testing.T) {
	lines := freshNetwork(t)
	SetActive(nil)
	sweeps := stats.sweeps.Load()
	SetNetwork(301)
	SetNetwork(302)
	if s := stats.sweeps.Load() - sweeps; s != 1 {
		t.Errorf("%d sweep(s), want 1", s)
	}
	if len(*lines) != 0 {
		t.Errorf("lines without an instance: %q", *lines)
	}
}

// A dial that began on the network left and completes after the sweep is
// closed and refused; one that begins after the change goes through.
func TestLateDialIsClosed(t *testing.T) {
	addr := listenTCPHold(t)
	freshNetwork(t)
	SetNetwork(401)
	for _, dest := range []xnet.Destination{tcpDest, udpDest} {
		var late net.Conn
		next := int64(402)
		if dest.Network == xnet.Network_UDP {
			next = 403
		}
		inner := recordingDialer{inner: fakeDialer{tcpAddr: addr}, last: &late,
			after: func() { SetNetwork(next) }}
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
		t.Fatalf("dial after the change: %v", err)
	}
	c.Close()
}

// The stop of an instance closes what it left open, TCP and UDP, and refuses a
// dial that began before it.
func TestCloseAll(t *testing.T) {
	freshNetwork(t)
	d := Dialer{Inner: fakeDialer{tcpAddr: listenTCPHold(t)}}
	tcp, udp := dialBoth(t, d)
	gen := connGen.Load()
	if n := CloseAll(); n != 2 {
		t.Errorf("closed %d, want 2", n)
	}
	if !isClosed(t, tcp) || !isClosed(t, udp) {
		t.Error("a socket dialed before the stop is still open after it")
	}
	if registerConn(tcp, gen) {
		t.Error("a dial from before the stop was let out")
	}
	// The next session's sockets are its own.
	tcp2, udp2 := dialBoth(t, d)
	if isClosed(t, tcp2) || isClosed(t, udp2) {
		t.Error("a socket dialed after the stop is closed")
	}
	if n := CloseAll(); n != 2 {
		t.Errorf("second stop closed %d, want 2", n)
	}
}
