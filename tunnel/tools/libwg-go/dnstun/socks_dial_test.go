// wgkeybot (not upstream).

package dnstun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// fakeSOCKS answers one CONNECT with reply rep, then echoes. It hands the
// request it got to req.
func fakeSOCKS(t *testing.T, rep byte, req chan<- []byte) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		io.ReadFull(c, greet[:])
		c.Write([]byte{5, 0})
		buf := make([]byte, 22)
		n, _ := c.Read(buf)
		req <- buf[:n]
		c.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
		if rep == 0 {
			io.Copy(c, c)
		}
	}()
	return l.Addr().String()
}

func TestDialSOCKSConnectsToAnIPTarget(t *testing.T) {
	req := make(chan []byte, 1)
	proxy := fakeSOCKS(t, 0, req)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialSOCKS5(ctx, proxy, "192.0.2.10:56100")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := []byte{5, 1, 0, 1, 192, 0, 2, 10, 0xDB, 0x24}
	if got := <-req; !bytes.Equal(got, want) {
		t.Errorf("request %v, want %v", got, want)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Errorf("echo %q, %v", buf, err)
	}
}

func TestDialSOCKSReportsTheRefusal(t *testing.T) {
	req := make(chan []byte, 1)
	proxy := fakeSOCKS(t, 2, req)
	_, err := dialSOCKS5(context.Background(), proxy, "[2001:db8::1]:56100")
	var se *SOCKSError
	if !errors.As(err, &se) || se.Code != 2 {
		t.Fatalf("err %v, want the ruleset refusal", err)
	}
	if got := <-req; len(got) != 22 || got[3] != 4 {
		t.Errorf("IPv6 request %v", got)
	}
}

func TestDialSOCKSGivesUpWithItsContext(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(5 * time.Second) // a tunnel that never answers
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := dialSOCKS5(ctx, l.Addr().String(), "192.0.2.10:56100"); err == nil {
		t.Fatal("dialled through a silent proxy")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %s", d)
	}
}
