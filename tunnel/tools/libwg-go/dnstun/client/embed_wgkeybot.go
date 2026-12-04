// wgkeybot additions to the vendored MasterDnsVPN client (not upstream).

package client

import (
	"sync"
	"syscall"
)

// SocketControl, when set, is called for every upstream UDP socket (resolver
// pool, MTU probes, health checks, tunnel workers) in place of upstream's
// FD_CONTROL_UNIX_SOCKET handoff, before the socket is connected or bound.
// libwg-go sets it to VpnService.protect() plus the bind to the physical
// network: inside our own VpnService an unprotected resolver socket would be
// routed back into the tunnel. Local listeners never pass through it.
var SocketControl func(network, address string, c syscall.RawConn) error

// listening records which clients have their loopback listener open. Run opens
// it only after the session is initialized and closes it when the session is
// reset, so it is the "ready" an embedding host waits for. Upstream's
// sessionReady is read without a lock, and a probe connection would open a
// real stream in TCP (forward) mode, hence this. Kept beside the Client, not
// in it, so the upstream struct stays as it is.
var listening sync.Map // *Client -> struct{}

func markListening(c *Client, on bool) {
	if c == nil {
		return
	}
	if on {
		listening.Store(c, struct{}{})
	} else {
		listening.Delete(c)
	}
}

// Listening reports whether c's loopback listener is open, that is, whether a
// session is up and streams can be opened through it.
func (c *Client) Listening() bool {
	_, ok := listening.Load(c)
	return ok
}

// Forget drops c from the listening record after its Run has returned, and
// closes its DNS-over-TCP connections (tcp_dns_wgkeybot.go).
func (c *Client) Forget() {
	listening.Delete(c)
	c.closeTCPDNS()
}
