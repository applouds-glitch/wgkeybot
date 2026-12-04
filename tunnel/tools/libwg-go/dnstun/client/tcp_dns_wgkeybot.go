// wgkeybot additions to the vendored MasterDnsVPN client (not upstream): DNS
// over TCP to the resolvers.
//
// On RTK LTE on 2026-12-03 (15:01 and 15:15-15:19 MSK, while benching) UDP 53
// to third-party resolvers was dropped outright, ya.ru included, while TCP 53
// to the same resolvers answered in 140-260 ms and UDP to RTK's own resolver
// still worked. Upstream speaks UDP only, so the tunnel failed or took 15 s to
// 2 min. With RESOLVER_TRANSPORT = "tcp" every exchange with a resolver goes
// over TCP instead: MTU probes, session init, the data path and the close
// burst. Each resolver gets one connection (RFC 7766 framing: a two-byte
// length before each message) with any number of queries in flight; a reply
// goes to the exchange that waits for its ID and question, and any other
// reply to the runtime, as a UDP one would.

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun/config"
)

// tcpLocalAddr stands for the local socket in the balancer's send/reply
// matching (resolver, local address, DNS ID): a TCP reply is matched with its
// query whichever writer sent it.
const tcpLocalAddr = "tcp"

var (
	errTCPDNSClosed       = errors.New("dns over tcp: closed")
	errTCPDNSNotConnected = errors.New("dns over tcp: connecting")
	errTCPDNSConnLost     = errors.New("dns over tcp: connection lost")
)

// tcpDNSPool holds one connection per resolver.
type tcpDNSPool struct {
	dial func(ctx context.Context, address string) (net.Conn, error)
	// dialTimeout bounds a connect. A resolver that does not take one within
	// it is no better over TCP than the UDP it replaces.
	dialTimeout time.Duration
	// writeTimeout bounds one frame: a resolver that stops reading costs the
	// writer this long once, then its connection is dropped.
	writeTimeout time.Duration
	// inbound carries the replies no exchange waits for, to the runtime.
	inbound chan tcpDNSReply

	mu     sync.Mutex
	conns  map[netip.AddrPort]*tcpDNSConn
	closed bool
}

type tcpDNSReply struct {
	data []byte
	from *net.UDPAddr
}

func newTCPDNSPool(dial func(ctx context.Context, address string) (net.Conn, error)) *tcpDNSPool {
	return &tcpDNSPool{
		dial:         dial,
		dialTimeout:  3 * time.Second,
		writeTimeout: 2 * time.Second,
		inbound:      make(chan tcpDNSReply, 1024),
		conns:        make(map[netip.AddrPort]*tcpDNSConn),
	}
}

// resolverAddrPort reads a resolver label or address: IP:PORT, [IPv6]:PORT,
// or a bare IP for port 53.
func resolverAddrPort(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(a.Unmap(), 53), nil
}

func (p *tcpDNSPool) get(address string) (*tcpDNSConn, error) {
	ap, err := resolverAddrPort(address)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errTCPDNSClosed
	}
	tc := p.conns[ap]
	if tc == nil {
		tc = &tcpDNSConn{
			pool:    p,
			ap:      ap,
			addr:    net.UDPAddrFromAddrPort(ap),
			waiters: make(map[uint16][]*tcpDNSWaiter),
		}
		p.conns[ap] = tc
	}
	return tc, nil
}

// Close ends every connection; the pool takes no new ones.
func (p *tcpDNSPool) Close() {
	p.mu.Lock()
	p.closed = true
	conns := p.conns
	p.conns = make(map[netip.AddrPort]*tcpDNSConn)
	p.mu.Unlock()
	for _, tc := range conns {
		tc.close()
	}
}

// tcpDNSConn is the connection to one resolver, redialed when it is lost.
type tcpDNSConn struct {
	pool *tcpDNSPool
	ap   netip.AddrPort
	addr *net.UDPAddr

	mu      sync.Mutex
	live    *tcpDNSLive
	dialing chan struct{} // closed when the running dial ends
	dialErr error
	closed  bool
	waiters map[uint16][]*tcpDNSWaiter

	wmu sync.Mutex // one frame at a time on the wire
}

type tcpDNSLive struct {
	conn net.Conn
	dead chan struct{}
	once sync.Once
}

func (l *tcpDNSLive) kill() {
	l.once.Do(func() {
		close(l.dead)
		_ = l.conn.Close()
	})
}

type tcpDNSWaiter struct {
	question []byte
	ch       chan []byte
}

// connect returns the live connection, starting a dial when there is none.
// With wait it waits for that dial (or ctx); without, it returns
// errTCPDNSNotConnected at once, so a writer serving every resolver is never
// held by one that is slow to connect.
func (tc *tcpDNSConn) connect(ctx context.Context, wait bool) (*tcpDNSLive, error) {
	tc.mu.Lock()
	if tc.closed {
		tc.mu.Unlock()
		return nil, errTCPDNSClosed
	}
	if tc.live != nil {
		l := tc.live
		tc.mu.Unlock()
		return l, nil
	}
	dialing := tc.dialing
	if dialing == nil {
		dialing = make(chan struct{})
		tc.dialing = dialing
		go tc.dial(dialing)
	}
	tc.mu.Unlock()
	if !wait {
		return nil, errTCPDNSNotConnected
	}
	select {
	case <-dialing:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.live != nil {
		return tc.live, nil
	}
	if tc.closed {
		return nil, errTCPDNSClosed
	}
	return nil, tc.dialErr
}

func (tc *tcpDNSConn) dial(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), tc.pool.dialTimeout)
	conn, err := tc.pool.dial(ctx, tc.ap.String())
	cancel()

	tc.mu.Lock()
	tc.dialing = nil
	if err == nil && tc.closed {
		_ = conn.Close()
		err = errTCPDNSClosed
	}
	if err == nil {
		l := &tcpDNSLive{conn: conn, dead: make(chan struct{})}
		tc.live = l
		go tc.readLoop(l)
	}
	tc.dialErr = err
	tc.mu.Unlock()
	close(done)
}

// drop retires l; the next use dials again.
func (tc *tcpDNSConn) drop(l *tcpDNSLive) {
	tc.mu.Lock()
	if tc.live == l {
		tc.live = nil
	}
	tc.mu.Unlock()
	l.kill()
}

func (tc *tcpDNSConn) close() {
	tc.mu.Lock()
	tc.closed = true
	l := tc.live
	tc.live = nil
	tc.mu.Unlock()
	if l != nil {
		l.kill()
	}
}

func (tc *tcpDNSConn) write(l *tcpDNSLive, msg []byte) error {
	if len(msg) > 0xffff {
		return errors.New("dns over tcp: message too long")
	}
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame, uint16(len(msg)))
	copy(frame[2:], msg)

	tc.wmu.Lock()
	_ = l.conn.SetWriteDeadline(time.Now().Add(tc.pool.writeTimeout))
	_, err := l.conn.Write(frame)
	tc.wmu.Unlock()
	if err != nil {
		tc.drop(l)
		return err
	}
	return nil
}

// Send writes a query whose reply goes to the runtime. With no connection
// yet it starts one and fails this query: the tunnel's ARQ sends again.
func (tc *tcpDNSConn) Send(msg []byte) error {
	l, err := tc.connect(context.Background(), false)
	if err != nil {
		return err
	}
	return tc.write(l, msg)
}

// Exchange writes a query and waits for its reply, connecting first if need
// be, until ctx ends.
func (tc *tcpDNSConn) Exchange(ctx context.Context, msg []byte) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("malformed dns query")
	}
	l, err := tc.connect(ctx, true)
	if err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(msg)
	w := &tcpDNSWaiter{question: dnsQuestion(msg), ch: make(chan []byte, 1)}
	tc.mu.Lock()
	tc.waiters[id] = append(tc.waiters[id], w)
	tc.mu.Unlock()
	defer tc.forget(id, w)

	if err := tc.write(l, msg); err != nil {
		return nil, err
	}
	select {
	case reply := <-w.ch:
		return reply, nil
	case <-l.dead:
		return nil, errTCPDNSConnLost
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (tc *tcpDNSConn) forget(id uint16, w *tcpDNSWaiter) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	ws := tc.waiters[id]
	for i, x := range ws {
		if x == w {
			ws = append(ws[:i:i], ws[i+1:]...)
			break
		}
	}
	if len(ws) == 0 {
		delete(tc.waiters, id)
	} else {
		tc.waiters[id] = ws
	}
}

// claim hands a reply to the exchange waiting for it, if any.
func (tc *tcpDNSConn) claim(msg []byte) bool {
	id := binary.BigEndian.Uint16(msg)
	q := dnsQuestion(msg)
	tc.mu.Lock()
	ws := tc.waiters[id]
	for i, w := range ws {
		if w.question == nil || q == nil || bytes.EqualFold(w.question, q) {
			rest := append(ws[:i:i], ws[i+1:]...)
			if len(rest) == 0 {
				delete(tc.waiters, id)
			} else {
				tc.waiters[id] = rest
			}
			tc.mu.Unlock()
			w.ch <- msg
			return true
		}
	}
	tc.mu.Unlock()
	return false
}

func (tc *tcpDNSConn) readLoop(l *tcpDNSLive) {
	defer tc.drop(l)
	r := bufio.NewReaderSize(l.conn, 8<<10)
	var size [2]byte
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, msg); err != nil {
			return
		}
		if len(msg) < 12 || msg[2]&0x80 == 0 { // not a DNS response
			continue
		}
		if tc.claim(msg) {
			continue
		}
		select {
		case tc.pool.inbound <- tcpDNSReply{data: msg, from: tc.addr}:
		default: // the runtime is behind or not running: as a lost datagram
		}
	}
}

// dnsQuestion is the question section of a one-question message, which a
// reply repeats; nil when it cannot be read.
func dnsQuestion(msg []byte) []byte {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return nil
	}
	i := 12
	for {
		if i >= len(msg) {
			return nil
		}
		n := int(msg[i])
		if n == 0 {
			i++
			break
		}
		if n&0xc0 != 0 {
			return nil
		}
		i += 1 + n
	}
	if i+4 > len(msg) {
		return nil
	}
	return msg[12 : i+4]
}

// tcpDNSPools keeps each client's pool beside it, not in the upstream struct.
var tcpDNSPools sync.Map // *Client -> *tcpDNSPool

// resolverTCP tells whether this client reaches its resolvers over TCP.
func (c *Client) resolverTCP() bool {
	return c != nil && c.cfg.ResolverTransport == config.ResolverTransportTCP
}

func (c *Client) tcpDNS() *tcpDNSPool {
	if p, ok := tcpDNSPools.Load(c); ok {
		return p.(*tcpDNSPool)
	}
	p := newTCPDNSPool(func(ctx context.Context, address string) (net.Conn, error) {
		d := net.Dialer{Control: c.protectControl}
		return d.DialContext(ctx, "tcp", address)
	})
	if actual, loaded := tcpDNSPools.LoadOrStore(c, p); loaded {
		return actual.(*tcpDNSPool)
	}
	return p
}

func (c *Client) closeTCPDNS() {
	if p, ok := tcpDNSPools.LoadAndDelete(c); ok {
		p.(*tcpDNSPool).Close()
	}
}

// sendDNSOverTCP is the runtime writers' WriteToUDP in TCP mode.
func (c *Client) sendDNSOverTCP(to *net.UDPAddr, packet []byte) error {
	tc, err := c.tcpDNS().get(to.String())
	if err != nil {
		return err
	}
	return tc.Send(packet)
}

// exchangeDNSOverTCP is one query and its reply in TCP mode.
func (c *Client) exchangeDNSOverTCP(ctx context.Context, resolverLabel string, packet []byte, timeout time.Duration) ([]byte, error) {
	tc, err := c.tcpDNS().get(resolverLabel)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return tc.Exchange(ctx, packet)
}

// asyncTCPReaderWorker is the reader workers' counterpart for TCP: it moves
// the replies the connections read into the runtime's rxChannel. It runs
// inside the runtime, as they do, because the channel is replaced between
// sessions while no runtime worker uses it.
func (c *Client) asyncTCPReaderWorker(ctx context.Context) {
	defer c.asyncWG.Done()
	in := c.tcpDNS().inbound
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-in:
			buf := c.udpBufferPool.Get().([]byte)
			if cap(buf) < len(r.data) {
				c.udpBufferPool.Put(buf)
				continue
			}
			n := copy(buf[:cap(buf)], r.data)
			select {
			case c.rxChannel <- asyncReadPacket{data: buf[:n], addr: r.from, localAddr: tcpLocalAddr}:
			default:
				c.udpBufferPool.Put(buf)
				c.onRXDrop(r.from)
			}
		}
	}
}
