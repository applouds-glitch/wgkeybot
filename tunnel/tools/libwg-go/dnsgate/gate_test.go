package dnsgate

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestHelloAndFramesRoundTrip(t *testing.T) {
	b, err := AppendHello(nil, "192.0.2.7:56000")
	if err != nil {
		t.Fatal(err)
	}
	b = AppendFrame(b, FrameData, []byte("datagram"))
	b = AppendFrame(b, FrameAck, AckPayload(1<<40+5))
	r := bufio.NewReader(bytes.NewReader(b))
	target, err := ReadHello(r)
	if err != nil || target != "192.0.2.7:56000" {
		t.Fatalf("hello: %q, %v", target, err)
	}
	buf := make([]byte, MaxFramePayload)
	typ, p, err := ReadFrame(r, buf)
	if err != nil || typ != FrameData || string(p) != "datagram" {
		t.Fatalf("data frame: %d %q %v", typ, p, err)
	}
	typ, p, err = ReadFrame(r, buf)
	if err != nil || typ != FrameAck {
		t.Fatalf("ack frame: %d %v", typ, err)
	}
	if total, err := ParseAck(p); err != nil || total != 1<<40+5 {
		t.Fatalf("ack: %d %v", total, err)
	}
}

func TestHelloRejectsAStranger(t *testing.T) {
	for _, in := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), append([]byte(helloMagic), 0)} {
		if _, err := ReadHello(bytes.NewReader(in)); err == nil {
			t.Errorf("%q taken as a hello", in)
		}
	}
}

func TestPolicyTakesOnlyATurnProxyPortOnAPublicAddress(t *testing.T) {
	ports, err := ParsePorts("56000, 56002-56003")
	if err != nil {
		t.Fatal(err)
	}
	p := &TargetPolicy{Ports: ports}
	for _, ok := range []string{"8.8.4.4:56000", "8.8.4.4:56003", "[2a00:1450::1]:56002"} {
		if _, err := p.Check(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"8.8.4.4:53", "8.8.4.4:56001", "127.0.0.1:56000", "10.66.66.1:56000",
		"192.168.1.1:56000", "169.254.1.1:56000", "0.0.0.0:56000", "[::1]:56000",
		"224.0.0.1:56000", "example.com:56000", "8.8.4.4",
	} {
		if _, err := p.Check(bad); err == nil {
			t.Errorf("%s allowed", bad)
		}
	}
	nets, _ := ParseNets("8.8.0.0/16")
	p.Nets = nets
	if _, err := p.Check("1.1.1.1:56000"); err == nil {
		t.Error("a target outside -nets allowed")
	}
}

func TestPolicyTakesStreamsFromThisHostOnly(t *testing.T) {
	own := netip.MustParseAddr("203.0.113.9")
	p := &TargetPolicy{localAddrs: func() []netip.Addr { return []netip.Addr{own} }}
	for addr, want := range map[string]bool{
		"127.0.0.1:4000": true, "203.0.113.9:4000": true, "198.51.100.1:4000": false,
	} {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		if got := p.SourceAllowed(a); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

// startGate runs a gate on loopback that may send anywhere, and a UDP server
// for it to send to that echoes every datagram and also hands it to got.
func startGate(t *testing.T) (gate string, server *net.UDPConn, got chan []byte) {
	t.Helper()
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	got = make(chan []byte, 256)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			select {
			case got <- p:
			default:
			}
			server.WriteToUDP(p, from)
		}
	}()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	g := &Gate{
		Policy:       TargetPolicy{Ports: []PortRange{{1, 65535}}, AnyAddress: true},
		Log:          testLogger(t),
		MaxConns:     8,
		HelloTimeout: 5 * time.Second,
		IdleTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go g.Serve(l)
	return l.Addr().String(), server, got
}

func dialGate(t *testing.T, gate, target string) (net.Conn, *bufio.Reader, byte) {
	t.Helper()
	c, err := net.Dial("tcp", gate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	hello, _ := AppendHello(nil, target)
	c.Write(hello)
	r := bufio.NewReader(c)
	status, err := r.ReadByte()
	if err != nil {
		t.Fatalf("no answer to the hello: %v", err)
	}
	return c, r, status
}

func TestGateCarriesDatagramsBothWays(t *testing.T) {
	gate, server, got := startGate(t)
	c, r, status := dialGate(t, gate, server.LocalAddr().String())
	if status != StatusOK {
		t.Fatalf("status %d", status)
	}
	for i := 0; i < 3; i++ {
		c.Write(AppendFrame(nil, FrameData, []byte{byte(i), 1, 2, 3}))
	}
	for i := 0; i < 3; i++ {
		select {
		case p := <-got:
			if p[0] != byte(i) || len(p) != 4 {
				t.Fatalf("server got %v", p)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("nothing reached the server")
		}
	}
	buf := make([]byte, MaxFramePayload)
	echoes, acked := 0, uint64(0)
	for echoes < 3 || acked < 12 {
		typ, p, err := ReadFrame(r, buf)
		if err != nil {
			t.Fatalf("after %d echoes, %d acked: %v", echoes, acked, err)
		}
		switch typ {
		case FrameData:
			echoes++
		case FrameAck:
			acked, _ = ParseAck(p)
		}
	}
}

func TestGateRefusesATargetOutsideThePolicy(t *testing.T) {
	gate, _, _ := startGate(t)
	if _, _, status := dialGate(t, gate, "not an address"); status != StatusRefused {
		t.Errorf("status %d, want refused", status)
	}
}

func TestGateDropsWhatTheWindowDoesNotHold(t *testing.T) {
	gate, server, got := startGate(t)
	c, r, status := dialGate(t, gate, server.LocalAddr().String())
	if status != StatusOK {
		t.Fatalf("status %d", status)
	}
	// One datagram up, so that the server learns the gate's socket.
	c.Write(AppendFrame(nil, FrameData, []byte("hi")))
	<-got
	buf := make([]byte, MaxFramePayload)
	typ, _, err := ReadFrame(r, buf) // the echo of "hi"
	if err != nil || typ == FrameAck {
		// An ACK may come first; read on.
		for typ != FrameData && err == nil {
			typ, _, err = ReadFrame(r, buf)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	// 40 KB up, echoed down at once; the app acknowledges nothing.
	for i := 0; i < 40; i++ {
		c.Write(AppendFrame(nil, FrameData, make([]byte, 1000)))
	}
	down := 2
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		typ, p, err := ReadFrame(r, buf)
		if err != nil {
			break
		}
		if typ == FrameData {
			down += len(p)
		}
	}
	if down > flowInitial+flowSmallSlack {
		t.Errorf("%d bytes came down with nothing acknowledged; the window is %d", down, flowInitial)
	}
	if down < flowInitial-1000 {
		t.Errorf("only %d bytes came down; the window is %d", down, flowInitial)
	}
}

// syncBuffer collects the gate's log lines; the test prints them when it
// ends, since the gate's goroutines may still write after that.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}
