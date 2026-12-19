/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpProgressOf reads TCP_INFO and the send queue; false for a closed socket.
// Read-only calls on a socket we opened, which an app may make on Android
// (relay_tcp_info_linux.go reads the relays' sockets the same way).
//
// sent is the bytes the other side has acknowledged, not the bytes sent as
// on Darwin: an acknowledgement is the answer itself, and the kernel has
// counted it since 4.1, the bytes sent only since 4.19. waiting is SIOCOUTQ,
// what the socket holds not yet acknowledged, sent or not, on any kernel.
//
// The struct has grown with the kernel and an older one fills only the front
// of it. Before 5.4 it has no send window, which reads as zero: every
// connection is then "held back by the other side" and none is ever closed
// here — the watch does nothing rather than guess. Before 4.1 the byte
// counters are zero too.
func tcpProgressOf(c *net.TCPConn) (tcpProgress, bool) {
	rc, err := c.SyscallConn()
	if err != nil {
		return tcpProgress{}, false
	}
	var info *unix.TCPInfo
	var queued int
	var qerr error
	if cerr := rc.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		queued, qerr = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
	}); cerr != nil || err != nil || qerr != nil || info == nil || queued < 0 {
		return tcpProgress{}, false
	}
	return tcpProgress{
		rx:      info.Bytes_received,
		sent:    info.Bytes_acked,
		resent:  uint64(info.Total_retrans),
		waiting: uint32(queued),
		held:    info.Snd_wnd < info.Snd_mss,
	}, true
}
