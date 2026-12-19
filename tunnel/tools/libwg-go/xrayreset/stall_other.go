//go:build !darwin && !linux

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import "net"

func tcpProgressOf(*net.TCPConn) (tcpProgress, bool) { return tcpProgress{}, false }
