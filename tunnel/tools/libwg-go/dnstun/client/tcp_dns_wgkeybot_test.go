package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func dnsQuery(id uint16, name string) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 16, 0, 1) // TXT IN
}

func dnsReply(q []byte) []byte {
	r := append([]byte(nil), q...)
	r[2] |= 0x80
	return append(r, 0xc0, 0x0c) // a stand-in answer after the question
}

// tcpDNSServer is a resolver over TCP: serve gets each connection's queries
// and writes what it likes back.
type tcpDNSServer struct {
	ln    net.Listener
	conns chan net.Conn
}

func newTCPDNSServer(t *testing.T) *tcpDNSServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tcpDNSServer{ln: ln, conns: make(chan net.Conn, 8)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns <- c
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *tcpDNSServer) addr() string { return s.ln.Addr().String() }

// accept waits for the next connection; nil when none comes within 2 s.
// Safe from any goroutine: the test checks the nil.
func (s *tcpDNSServer) accept() net.Conn {
	select {
	case c := <-s.conns:
		return c
	case <-time.After(2 * time.Second):
		return nil
	}
}

func (s *tcpDNSServer) mustAccept(t *testing.T) net.Conn {
	t.Helper()
	c := s.accept()
	if c == nil {
		t.Fatal("no connection")
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeFrame(c net.Conn, msg []byte) error {
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame, uint16(len(msg)))
	copy(frame[2:], msg)
	_, err := c.Write(frame)
	return err
}

func testPool() *tcpDNSPool {
	return newTCPDNSPool(func(ctx context.Context, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", address)
	})
}

// Many queries in flight on one connection, answered in reverse order: each
// exchange gets its own reply.
func TestTCPDNSPipelinesAndMatchesOutOfOrder(t *testing.T) {
	srv := newTCPDNSServer(t)
	p := testPool()
	defer p.Close()
	tc, err := p.get(srv.addr())
	if err != nil {
		t.Fatal(err)
	}

	const n = 8
	go func() {
		c := srv.accept()
		if c == nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		var qs [][]byte
		for len(qs) < n {
			q, err := readFrame(r)
			if err != nil {
				return
			}
			qs = append(qs, q)
		}
		for i := n - 1; i >= 0; i-- {
			writeFrame(c, dnsReply(qs[i]))
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := dnsQuery(uint16(100+i), "q"+string(rune('a'+i))+".v.example")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			r, err := tc.Exchange(ctx, q)
			if err != nil {
				errs <- err
				return
			}
			if binary.BigEndian.Uint16(r) != uint16(100+i) || string(dnsQuestion(r)) != string(dnsQuestion(q)) {
				errs <- errors.New("got another query's reply")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if len(srv.conns) != 0 {
		t.Error("more than one connection for one resolver")
	}
}

// A reply no exchange waits for (the data path's, or one whose question does
// not match) goes to the runtime, marked with the resolver it came from.
func TestTCPDNSOtherRepliesGoToTheRuntime(t *testing.T) {
	srv := newTCPDNSServer(t)
	p := testPool()
	defer p.Close()
	tc, _ := p.get(srv.addr())

	if err := tc.Send(dnsQuery(7, "data.v.example")); !errors.Is(err, errTCPDNSNotConnected) {
		t.Fatalf("Send before the connection = %v, want errTCPDNSNotConnected", err)
	}
	c := srv.mustAccept(t)
	r := bufio.NewReader(c)
	eventuallyTrue(t, func() bool { return tc.Send(dnsQuery(7, "data.v.example")) == nil })
	q, err := readFrame(r)
	if err != nil {
		t.Fatal(err)
	}

	// An exchange waits on ID 7 for another name: the data reply is not its.
	exchanged := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err := tc.Exchange(ctx, dnsQuery(7, "probe.v.example"))
		exchanged <- err
	}()
	if _, err := readFrame(r); err != nil {
		t.Fatal(err)
	}
	writeFrame(c, dnsReply(q))

	select {
	case got := <-p.inbound:
		if got.from.String() != srv.addr() || binary.BigEndian.Uint16(got.data) != 7 {
			t.Errorf("inbound from %v id %d", got.from, binary.BigEndian.Uint16(got.data))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the data reply never reached the runtime")
	}
	if err := <-exchanged; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the probe took a reply that was not its: %v", err)
	}
}

// The resolver hangs up (idle timeout): waiters fail at once, not at their
// deadline, and the next exchange dials again.
func TestTCPDNSRedialsAfterTheResolverHangsUp(t *testing.T) {
	srv := newTCPDNSServer(t)
	p := testPool()
	defer p.Close()
	tc, _ := p.get(srv.addr())

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := tc.Exchange(ctx, dnsQuery(1, "a.v.example"))
		done <- err
	}()
	c := srv.mustAccept(t)
	if _, err := readFrame(bufio.NewReader(c)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c.Close()
	if err := <-done; !errors.Is(err, errTCPDNSConnLost) || time.Since(start) > time.Second {
		t.Fatalf("waiter got %v after %v, want errTCPDNSConnLost at once", err, time.Since(start))
	}

	go func() {
		c := srv.accept()
		if c == nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		q, err := readFrame(r)
		if err == nil {
			writeFrame(c, dnsReply(q))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := tc.Exchange(ctx, dnsQuery(2, "b.v.example")); err != nil {
		t.Fatalf("exchange after the hang-up: %v", err)
	}
}

func TestTCPDNSTimesOutAndCloses(t *testing.T) {
	srv := newTCPDNSServer(t)
	p := testPool()
	tc, _ := p.get(srv.addr())
	go func() { // takes the connection, never answers
		if c := srv.accept(); c != nil {
			t.Cleanup(func() { c.Close() })
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := tc.Exchange(ctx, dnsQuery(3, "c.v.example"))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want a timeout (upstream tells a lost probe by it)", err)
	}

	p.Close()
	if _, err := tc.Exchange(context.Background(), dnsQuery(4, "d.v.example")); !errors.Is(err, errTCPDNSClosed) {
		t.Errorf("exchange after Close = %v", err)
	}
	if _, err := p.get(srv.addr()); !errors.Is(err, errTCPDNSClosed) {
		t.Errorf("get after Close = %v", err)
	}
}

func TestTCPDNSDialFailureReportsIt(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	p := testPool()
	defer p.Close()
	tc, _ := p.get(addr)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := tc.Exchange(ctx, dnsQuery(5, "e.v.example")); err == nil {
		t.Fatal("exchange to a closed port succeeded")
	}
}

func TestResolverAddrPortForms(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4:53":         "1.2.3.4:53",
		"1.2.3.4":            "1.2.3.4:53",
		"[2001:db8::1]:5353": "[2001:db8::1]:5353",
		"::ffff:1.2.3.4":     "1.2.3.4:53",
	} {
		ap, err := resolverAddrPort(in)
		if err != nil || ap.String() != want {
			t.Errorf("%q -> %v, %v; want %s", in, ap, err, want)
		}
	}
	if _, err := resolverAddrPort("resolver.example:53"); err == nil {
		t.Error("a host name was taken for an address")
	}
}

func TestDNSQuestion(t *testing.T) {
	q := dnsQuery(9, "abc.v.example")
	if got := dnsQuestion(q); string(got) != string(q[12:]) {
		t.Errorf("question %x, want %x", got, q[12:])
	}
	if dnsQuestion(dnsReply(q)) == nil {
		t.Error("no question in a reply")
	}
	for _, bad := range [][]byte{q[:11], q[:15], append(q[:12:12], 0xc0, 0x0c, 0, 16, 0, 1)} {
		if dnsQuestion(bad) != nil {
			t.Errorf("question read from %x", bad)
		}
	}
}

func eventuallyTrue(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition never held")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
