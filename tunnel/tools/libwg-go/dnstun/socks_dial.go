// wgkeybot (not upstream).

package dnstun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// SOCKSError is the tunnel server's refusal of a stream: the SOCKS5 reply code.
// 2 is its ruleset (it refuses loopback, seen 2026-12-05), 5 a target that
// refused the connection.
type SOCKSError struct{ Code byte }

func (e *SOCKSError) Error() string {
	names := map[byte]string{
		1: "general failure", 2: "not allowed by the server's ruleset", 3: "network unreachable",
		4: "host unreachable", 5: "connection refused", 6: "TTL expired",
		7: "command not supported", 8: "address type not supported",
	}
	if n, ok := names[e.Code]; ok {
		return "dnstun: stream refused: " + n
	}
	return fmt.Sprintf("dnstun: stream refused: SOCKS5 reply %d", e.Code)
}

// DialSOCKS opens a stream through the tunnel to addr ("IP:port"): the SOCKS5
// CONNECT that HTTPClient's requests make, for a caller that speaks a protocol
// of its own on the stream. The server connects to addr from its own host.
func (h *Handle) DialSOCKS(ctx context.Context, addr string) (net.Conn, error) {
	if h.forward {
		return nil, errors.New("dnstun: a Forward tunnel has no SOCKS5 listener")
	}
	return dialSOCKS5(ctx, h.addr, addr)
}

func dialSOCKS5(ctx context.Context, proxy, target string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, fmt.Errorf("dnstun: target %q is not IP:port", target)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	// The answer to a CONNECT crosses the tunnel twice; ctx bounds the wait.
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	fail := func(err error) (net.Conn, error) {
		stop()
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil {
		return fail(fmt.Errorf("dnstun: SOCKS5 greeting: %w", err))
	}
	if greet[0] != 5 || greet[1] != 0 {
		return fail(fmt.Errorf("dnstun: SOCKS5 greeting answered %v", greet))
	}

	a := ap.Addr().Unmap()
	req := []byte{5, 1, 0}
	if a.Is4() {
		b := a.As4()
		req = append(append(req, 1), b[:]...)
	} else {
		b := a.As16()
		req = append(append(req, 4), b[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, ap.Port())
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return fail(fmt.Errorf("dnstun: SOCKS5 reply: %w", err))
	}
	if head[0] != 5 {
		return fail(fmt.Errorf("dnstun: SOCKS5 reply version %d", head[0]))
	}
	if head[1] != 0 {
		return fail(&SOCKSError{Code: head[1]})
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return fail(err)
		}
		skip = int(n[0]) + 2
	default:
		return fail(fmt.Errorf("dnstun: SOCKS5 reply address type %d", head[3]))
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fail(err)
	}
	if !stop() {
		c.Close()
		return nil, ctx.Err()
	}
	return c, nil
}
