/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/android/dnsgate"
)

var dnsTestKey = bytes.Repeat([]byte{0x5A}, wrapKeyLen)

// serverUnwrap opens a datagram the app sent, as the TURN proxy server does.
func serverUnwrap(t *testing.T, wire []byte) []byte {
	t.Helper()
	if len(wire) < wrapHdrLen+wrapPadLen {
		t.Fatalf("a datagram of %d bytes", len(wire))
	}
	counter, _ := readHeader(wire[:wrapHdrLen])
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	plain := append([]byte(nil), wire[wrapHdrLen:]...)
	xorKeystream(cipherFromHeader(wire), dnsTestKey, counter, ssrc, wrapDirClient, plain)
	pad := int(binary.BigEndian.Uint16(plain[len(plain)-wrapPadLen:]))
	return plain[:len(plain)-wrapPadLen-pad]
}

// fakeTurnProxy is the TURN proxy server: it hands what it opens to got,
// echoes STUN keepalives as the real one does, and answers to the last
// address it heard from.
type fakeTurnProxy struct {
	conn *net.UDPConn
	got  chan []byte
	last atomic.Pointer[net.UDPAddr]
	echo atomic.Bool
	tx   *wrapTxState
}

func startFakeTurnProxy(t *testing.T) *fakeTurnProxy {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	p := &fakeTurnProxy{conn: c, got: make(chan []byte, 64), tx: newWrapTxState()}
	p.echo.Store(true)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.last.Store(from)
			plain := serverUnwrap(t, buf[:n])
			if isStunKeepalive(plain) {
				if p.echo.Load() {
					c.WriteToUDP(serverWrap(dnsTestKey, plain, p.tx), from)
				}
				continue
			}
			select {
			case p.got <- plain:
			default:
			}
		}
	}()
	return p
}

func (p *fakeTurnProxy) next(t *testing.T) []byte {
	t.Helper()
	select {
	case b := <-p.got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing reached the TURN proxy server")
		return nil
	}
}

// startTestGate is a real gate on loopback that may send to loopback.
func startTestGate(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	g := &dnsgate.Gate{
		Policy:       dnsgate.TargetPolicy{Ports: []dnsgate.PortRange{{Lo: 1, Hi: 65535}}, AnyAddress: true},
		Log:          log.New(io.Discard, "", 0),
		MaxConns:     8,
		HelloTimeout: 5 * time.Second,
		IdleTimeout:  30 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go g.Serve(l)
	return l.Addr().String()
}

// countingDialer dials addr straight, standing in for the DNS tunnel.
func countingDialer(addr string, dials *atomic.Int32) gateDialer {
	return func(ctx context.Context) (net.Conn, func(), string, error) {
		dials.Add(1)
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return c, func() {}, "test", err
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// startTestTransport runs the transport for a WireGuard socket on loopback
// and returns that socket.
func startTestTransport(t *testing.T, peer string, dial gateDialer) *net.UDPConn {
	t.Helper()
	resetNetworkSwitch(t)
	setNetworkState(switchNetA, relayTransportChoice.Load(), time.Now())
	port := freeUDPPort(t)
	cfg, _ := json.Marshal(dnsTransportConfig{LocalPort: port, Peer: peer, WrapKey: hex.EncodeToString(dnsTestKey)})
	if code := startDNSTransport(string(cfg), dial); code != dnsStartOK {
		t.Fatalf("start: %d", code)
	}
	t.Cleanup(stopDNSTransport)
	wg, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Close() })
	return wg
}

func waitDNSState(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var st dnsTransportStatusJSON
		json.Unmarshal([]byte(dnsTransportStatus()), &st)
		if st.State == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the transport never got to %q: %s", want, dnsTransportStatus())
}

func TestDNSTransportCarriesWireGuardBothWays(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	wg := startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, dnsStateUp)

	// The session header comes first, as through a relay: 16 bytes of session
	// ID and stream 0.
	hs := server.next(t)
	if len(hs) != 17 || hs[16] != 0 {
		t.Fatalf("first datagram %x, want the 17-byte session header", hs)
	}
	if again := server.next(t); !bytes.Equal(again, hs) {
		t.Fatalf("second datagram %x, want the header again", again)
	}

	handshake := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...)
	wg.Write(handshake)
	if got := server.next(t); !bytes.Equal(got, handshake) {
		t.Fatalf("the server got %x", got)
	}

	reply := append([]byte{2, 0, 0, 0}, bytes.Repeat([]byte{7}, 88)...)
	server.conn.WriteToUDP(serverWrap(dnsTestKey, reply, server.tx), server.last.Load())
	buf := make([]byte, 2048)
	wg.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := wg.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("WireGuard got %x, %v", buf[:n], err)
	}
	if dials.Load() != 1 {
		t.Errorf("%d streams for one session", dials.Load())
	}
}

// silentGate answers the hello and then neither reads nor writes: a tunnel
// that went dark under the stream.
func silentGate(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := dnsgate.ReadHello(c); err == nil {
					c.Write([]byte{dnsgate.StatusOK})
				}
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

func shrinkDNSTimers(t *testing.T) {
	t.Helper()
	probe, dead, tick, bmin := dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin
	dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin = 100*time.Millisecond, 400*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin = probe, dead, tick, bmin })
}

func TestDNSTransportReplacesASilentStream(t *testing.T) {
	shrinkDNSTimers(t)
	var dials atomic.Int32
	startTestTransport(t, "192.0.2.1:56000", countingDialer(silentGate(t), &dials))
	deadline := time.Now().Add(5 * time.Second)
	for dials.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if dials.Load() < 3 {
		t.Fatalf("%d streams: a silent one was not replaced", dials.Load())
	}
}

func TestDNSTransportKeepsAQuietStreamThatAnswersItsProbes(t *testing.T) {
	shrinkDNSTimers(t)
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, dnsStateUp)
	time.Sleep(10 * dnsDeadAfter / 4) // two and a half dead windows of no WireGuard traffic
	if dials.Load() != 1 {
		t.Errorf("%d streams: a quiet stream whose probes are answered was replaced", dials.Load())
	}
}

func TestDNSTransportMovesToANewNetworkAtOnce(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, dnsStateUp)

	setNetworkState(switchNetB, relayTransportChoice.Load(), time.Now())
	deadline := time.Now().Add(3 * time.Second)
	for dials.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if dials.Load() != 2 {
		t.Fatalf("%d streams after a move to another network, want 2", dials.Load())
	}
	waitDNSState(t, dnsStateUp)

	// No network: the stream goes, and the transport waits for one.
	setNetworkState(0, relayTransportChoice.Load(), time.Now())
	waitDNSState(t, dnsStateWaitingNetwork)
	setNetworkState(switchNetA, relayTransportChoice.Load(), time.Now())
	waitDNSState(t, dnsStateUp)
	if dials.Load() != 3 {
		t.Errorf("%d streams after the network came back, want 3", dials.Load())
	}
}

func TestDNSTransportRefusesAConfigItCannotUse(t *testing.T) {
	resetNetworkSwitch(t)
	dial := func(context.Context) (net.Conn, func(), string, error) { panic("dialled") }
	port := freeUDPPort(t)
	for _, cfg := range []dnsTransportConfig{
		{LocalPort: port, Peer: "192.0.2.1:56000"},                                                 // no WRAP key
		{LocalPort: port, Peer: "turn.example.org:56000", WrapKey: hex.EncodeToString(dnsTestKey)}, // not IP:port
		{LocalPort: 0, Peer: "192.0.2.1:56000", WrapKey: hex.EncodeToString(dnsTestKey)},
	} {
		b, _ := json.Marshal(cfg)
		if code := startDNSTransport(string(b), dial); code != dnsStartBadConfig {
			t.Errorf("%+v: code %d", cfg, code)
			stopDNSTransport()
		}
	}
	if code := startDNSTransport("{", dial); code != dnsStartBadConfig {
		t.Errorf("bad JSON: code %d", code)
	}
}

// heldDialer dials addr once release is closed: a DNS tunnel still being
// raised when WireGuard sends its first handshake.
func heldDialer(addr string, release <-chan struct{}) gateDialer {
	return func(ctx context.Context) (net.Conn, func(), string, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, nil, "", ctx.Err()
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return c, func() {}, "test", err
	}
}

// nothingMore fails if anything reaches the server within a short while.
func (p *fakeTurnProxy) nothingMore(t *testing.T) {
	t.Helper()
	select {
	case b := <-p.got:
		t.Fatalf("the server got %x as well", b)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestDNSTransportSendsTheHandshakeTriedBeforeTheStream(t *testing.T) {
	server := startFakeTurnProxy(t)
	release := make(chan struct{})
	wg := startTestTransport(t, server.conn.LocalAddr().String(), heldDialer(startTestGate(t), release))

	initiation := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...)
	data := append([]byte{4, 0, 0, 0}, bytes.Repeat([]byte{5}, 44)...)
	wg.Write(initiation)
	wg.Write(data) // WireGuard holds its data until the handshake: not kept here
	time.Sleep(100 * time.Millisecond)
	close(release)
	waitDNSState(t, dnsStateUp)

	hs := server.next(t)
	if again := server.next(t); len(hs) != 17 || !bytes.Equal(again, hs) {
		t.Fatalf("got %x, %x, want the session header twice", hs, again)
	}
	if got := server.next(t); !bytes.Equal(got, initiation) {
		t.Fatalf("the server got %x, want the initiation tried before the stream", got)
	}
	server.nothingMore(t)
}

func TestDNSTransportDropsAHandshakeWireGuardHasGivenUp(t *testing.T) {
	old := dnsHoldInitiation
	dnsHoldInitiation = 50 * time.Millisecond
	t.Cleanup(func() { dnsHoldInitiation = old })
	server := startFakeTurnProxy(t)
	release := make(chan struct{})
	wg := startTestTransport(t, server.conn.LocalAddr().String(), heldDialer(startTestGate(t), release))

	wg.Write(append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...))
	time.Sleep(200 * time.Millisecond) // WireGuard has sent a newer one by now
	close(release)
	waitDNSState(t, dnsStateUp)
	server.next(t)
	server.next(t)
	server.nothingMore(t)
}
