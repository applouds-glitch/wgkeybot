//go:build darwin || linux

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"net"
	"testing"
	"time"
)

// The kernel's counters over loopback: what is read is what moved, and a
// closed socket reads as none.
func TestTCPProgressOf(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("conn is %T", c)
	}
	read := func(want func(tcpProgress) bool) tcpProgress {
		t.Helper()
		var p tcpProgress
		for range 100 {
			var ok bool
			if p, ok = tcpProgressOf(tcp); !ok {
				t.Fatal("no counters")
			}
			if want(p) {
				return p
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("counters %+v", p)
		return p
	}
	if _, err := c.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(make([]byte, 50)); err != nil {
		t.Fatal(err)
	}
	// Linux counts the SYN among the acknowledged bytes (101); only whether
	// the count moves between two readings matters (stuck).
	read(func(p tcpProgress) bool {
		return (p.sent == 100 || p.sent == 101) && p.rx == 50 && p.waiting == 0 && !p.held
	})

	// The peer reads nothing: data waits, and its window is what holds it.
	_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = c.Write(make([]byte, 64<<20))
	read(func(p tcpProgress) bool { return p.waiting > 0 && p.held })

	c.Close()
	if _, ok := tcpProgressOf(tcp); ok {
		t.Error("a closed socket has counters")
	}
}
