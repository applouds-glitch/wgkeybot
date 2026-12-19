/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpProgressOf reads TCP_CONNECTION_INFO; false for a closed socket. Here for
// the host tests on a Mac; the app runs stall_linux.go.
// Measured on macOS: an acknowledgement without data moves neither the
// received bytes nor the received packets, so an upload shows its progress
// only in what was sent and what waits.
func tcpProgressOf(c *net.TCPConn) (tcpProgress, bool) {
	rc, err := c.SyscallConn()
	if err != nil {
		return tcpProgress{}, false
	}
	var info *unix.TCPConnectionInfo
	if cerr := rc.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}); cerr != nil || err != nil {
		return tcpProgress{}, false
	}
	return tcpProgress{
		rx:      info.Rxbytes,
		sent:    info.Txbytes - info.Txretransmitbytes,
		resent:  info.Txretransmitpackets,
		waiting: info.Snd_sbbytes,
		held:    info.Snd_wnd < info.Maxseg,
	}, true
}
