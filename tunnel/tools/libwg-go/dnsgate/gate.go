package dnsgate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Gate takes the app's streams out of the DNS tunnel and gives each one a UDP
// socket of its own towards the TURN proxy server the app names. To that
// server a stream is one more relay: the app sends the WRAP'd session header
// and WireGuard packets it would send through a VK relay (peer type
// "wireguard"), and gets the server's answers back the same way.
type Gate struct {
	Policy TargetPolicy
	Log    *log.Logger

	// MaxConns caps the streams at once; each holds a UDP socket.
	MaxConns int
	// HelloTimeout bounds the wait for the hello: a stream that opens and says
	// nothing is not kept.
	HelloTimeout time.Duration
	// IdleTimeout ends a stream the app sent nothing on for this long. The app
	// probes every 25 s while it hears nothing, so only a dead one goes quiet.
	IdleTimeout time.Duration
	// WriteTimeout ends a stream that took no frame for this long: the tunnel
	// behind it is gone.
	WriteTimeout time.Duration

	conns atomic.Int64
	quiet logLimiter
}

func (g *Gate) logf(format string, args ...any) {
	if g.Log != nil {
		g.Log.Printf(format, args...)
	}
}

// Serve accepts streams on l until it fails.
func (g *Gate) Serve(l net.Listener) error {
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of descriptors and the like: wait it out rather than spin.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			g.logf("accept: %v; again in %s", err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !g.Policy.SourceAllowed(c.RemoteAddr()) {
			if g.quiet.allow(time.Now()) {
				g.logf("refused a stream from %s: not this host", c.RemoteAddr())
			}
			c.Close()
			continue
		}
		if n := g.conns.Add(1); g.MaxConns > 0 && n > int64(g.MaxConns) {
			g.conns.Add(-1)
			if g.quiet.allow(time.Now()) {
				g.logf("refused a stream: %d streams already", g.MaxConns)
			}
			c.Close()
			continue
		}
		go func() {
			defer g.conns.Add(-1)
			g.handle(c)
		}()
	}
}

func (g *Gate) handle(c net.Conn) {
	defer c.Close()
	start := time.Now()
	c.SetReadDeadline(start.Add(g.HelloTimeout))
	br := bufio.NewReaderSize(c, 64<<10)
	target, err := ReadHello(br)
	if err != nil {
		if errors.Is(err, ErrMalformed) {
			c.Write([]byte{StatusMalformed})
		}
		g.logf("stream %s: no hello: %v", c.RemoteAddr(), err)
		return
	}
	addr, err := g.Policy.Check(target)
	if err != nil {
		c.SetWriteDeadline(time.Now().Add(g.WriteTimeout))
		c.Write([]byte{StatusRefused})
		g.logf("stream %s: target refused: %v", c.RemoteAddr(), err)
		return
	}
	udp, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		c.SetWriteDeadline(time.Now().Add(g.WriteTimeout))
		c.Write([]byte{StatusUnreachable})
		g.logf("stream %s: %s: %v", c.RemoteAddr(), addr, err)
		return
	}
	defer udp.Close()
	c.SetWriteDeadline(time.Now().Add(g.WriteTimeout))
	if _, err := c.Write([]byte{StatusOK}); err != nil {
		return
	}

	l := &link{conn: c, writeTimeout: g.WriteTimeout}
	ctx, cancel := context.WithCancelCause(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); cancel(l.fromApp(br, udp, g.IdleTimeout)) }()
	go func() { defer wg.Done(); cancel(l.toApp(udp)) }()
	go func() { defer wg.Done(); l.acks.Run(ctx, l) }()
	<-ctx.Done()
	c.Close()
	udp.Close()
	wg.Wait()

	window, _, dropped := l.down.State(time.Now())
	g.logf("stream %s → %s ended after %s (%v): from the app %d datagrams, %d B; to it %d datagrams, %d B, %d dropped, window %d B",
		c.RemoteAddr(), addr, time.Since(start).Round(time.Second), context.Cause(ctx),
		l.upCount.Load(), l.acks.rx.Load(), l.downCount.Load(), l.downBytes.Load(), dropped, window)
}

// link is one stream's two directions.
type link struct {
	conn         net.Conn
	writeTimeout time.Duration
	wmu          sync.Mutex
	wbuf         []byte
	down         FlowWindow // what this side sends the app
	acks         AckSender  // what this side owes the app

	upCount, downCount, downBytes atomic.Uint64
}

func (l *link) WriteFrame(typ byte, payload []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	l.wbuf = AppendFrame(l.wbuf[:0], typ, payload)
	l.conn.SetWriteDeadline(time.Now().Add(l.writeTimeout))
	_, err := l.conn.Write(l.wbuf)
	return err
}

var errIdle = errors.New("the app sent nothing")

// fromApp hands the app's datagrams to the server and the app's ACKs to the
// window.
func (l *link) fromApp(br *bufio.Reader, udp *net.UDPConn, idle time.Duration) error {
	buf := make([]byte, MaxFramePayload)
	for {
		l.conn.SetReadDeadline(time.Now().Add(idle))
		typ, payload, err := ReadFrame(br, buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return errIdle
			}
			if errors.Is(err, io.EOF) {
				return errors.New("closed by the app")
			}
			return err
		}
		switch typ {
		case FrameData:
			l.upCount.Add(1)
			// A refused send (ICMP from a server that is down) is that
			// datagram's loss, not the stream's end: the server may be back
			// in a second.
			udp.Write(payload)
			l.acks.Received(len(payload))
		case FrameAck:
			total, err := ParseAck(payload)
			if err != nil {
				return err
			}
			l.down.Ack(total, time.Now())
		default:
			// A frame type this gate does not know is skipped: a newer app
			// may send one.
		}
	}
}

// toApp hands the server's datagrams to the app, as many as the window holds.
func (l *link) toApp(udp *net.UDPConn) error {
	buf := make([]byte, MaxFramePayload)
	for {
		n, err := udp.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// ECONNREFUSED from an earlier send: the next datagram may get through.
			var oe *net.OpError
			if errors.As(err, &oe) && !oe.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if !l.down.Admit(n, time.Now()) {
			continue
		}
		if err := l.WriteFrame(FrameData, buf[:n]); err != nil {
			return fmt.Errorf("to the app: %w", err)
		}
		l.downCount.Add(1)
		l.downBytes.Add(uint64(n))
	}
}

// AckSender tells the far end how much DATA this side has taken: at once when
// ackEvery bytes are owed, otherwise ackDelay after the first byte owed, so a
// lone datagram is acknowledged too without an ACK per datagram.
type AckSender struct {
	rx    atomic.Uint64
	kick  chan struct{}
	once  sync.Once
	acked uint64
}

var (
	ackEvery = 2 << 10
	ackDelay = 200 * time.Millisecond
)

// Total is how many DATA bytes this side has taken so far.
func (a *AckSender) Total() uint64 { return a.rx.Load() }

func (a *AckSender) init() { a.once.Do(func() { a.kick = make(chan struct{}, 1) }) }

func (a *AckSender) Received(n int) {
	a.init()
	a.rx.Add(uint64(n))
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// FrameWriter writes one frame whole; AckSender's writes and the caller's own
// go through the same one.
type FrameWriter interface {
	WriteFrame(typ byte, payload []byte) error
}

func (a *AckSender) Run(ctx context.Context, w FrameWriter) {
	a.init()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.kick:
		}
		t := time.NewTimer(ackDelay)
	wait:
		for a.rx.Load()-a.acked < uint64(ackEvery) {
			select {
			case <-a.kick:
			case <-t.C:
				break wait
			case <-ctx.Done():
				t.Stop()
				return
			}
		}
		t.Stop()
		if total := a.rx.Load(); total != a.acked {
			if w.WriteFrame(FrameAck, AckPayload(total)) != nil {
				return
			}
			a.acked = total
		}
	}
}

// logLimiter lets one line a second through, for the lines a stranger can
// make the gate write.
type logLimiter struct {
	mu   sync.Mutex
	last time.Time
}

func (l *logLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.last) < time.Second {
		return false
	}
	l.last = now
	return true
}
