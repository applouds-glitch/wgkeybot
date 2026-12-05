package dnstun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun/client"
	"golang.zx2c4.com/wireguard/android/dnstun/config"
)

func testConfig() Config {
	return Config{
		Domains:       []string{"v.example.org"},
		EncryptionKey: "0123456789abcdef0123456789abcdef",
		EncMethod:     2,
		Resolvers:     []string{"95.167.167.95", " 95.167.167.96:53 ", ""},
	}
}

func TestClientConfigKeepsTheSideChannelOffDisk(t *testing.T) {
	cfg, err := clientConfig(testConfig(), 18123)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenIP != "127.0.0.1" || cfg.ListenPort != 18123 {
		t.Errorf("listener %s:%d, want 127.0.0.1:18123", cfg.ListenIP, cfg.ListenPort)
	}
	if cfg.ProtocolType != "SOCKS5" {
		t.Errorf("protocol %q, want SOCKS5", cfg.ProtocolType)
	}
	if cfg.LocalDNSEnabled || cfg.LocalDNSCachePersist || cfg.AutoSaveRankedResolvers ||
		cfg.SaveMTUServersToFile || cfg.InteractiveStatsEnabled {
		t.Errorf("a file or stdin feature is on: dns=%v cache=%v ranked=%v mtu=%v stdin=%v",
			cfg.LocalDNSEnabled, cfg.LocalDNSCachePersist, cfg.AutoSaveRankedResolvers,
			cfg.SaveMTUServersToFile, cfg.InteractiveStatsEnabled)
	}
	if cfg.MicroBurstTestEnabled || cfg.RecheckBurstTestEnabled {
		t.Error("micro-burst qualification is on")
	}
	if cfg.MinDownloadMTU != 200 || cfg.MaxDownloadMTU != DefaultMaxDownloadMTU {
		t.Errorf("download MTU %d-%d, want 200-%d", cfg.MinDownloadMTU, cfg.MaxDownloadMTU, DefaultMaxDownloadMTU)
	}
	if len(cfg.Resolvers) != 2 {
		t.Fatalf("resolvers %v, want the two non-empty entries", cfg.Resolvers)
	}
	if cfg.DataEncryptionMethod != 2 || len(cfg.Domains) != 1 {
		t.Errorf("method %d domains %v", cfg.DataEncryptionMethod, cfg.Domains)
	}
}

func TestClientConfigForwardIsRawTCP(t *testing.T) {
	c := testConfig()
	c.Forward = true
	cfg, err := clientConfig(c, 18124)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProtocolType != "TCP" {
		t.Errorf("protocol %q, want TCP", cfg.ProtocolType)
	}
}

// All resolvers are probed in one go, so a round on a network that drops them
// all costs one probe timeout, not one per batch of 16.
func TestClientConfigProbesEveryResolverAtOnce(t *testing.T) {
	c := testConfig()
	c.Resolvers = nil
	for i := 1; i <= 35; i++ {
		c.Resolvers = append(c.Resolvers, fmt.Sprintf("198.51.100.%d", i))
	}
	cfg, err := clientConfig(c, 18124)
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg.EffectiveMTUTestParallelism(); p < 35 {
		t.Errorf("MTU tests %d at a time for 35 resolvers", p)
	}
}

func TestClientConfigTransport(t *testing.T) {
	for transport, want := range map[string]string{
		"":            config.ResolverTransportUDP,
		TransportAuto: config.ResolverTransportUDP, // Start alone; Side races both
		TransportUDP:  config.ResolverTransportUDP,
		TransportTCP:  config.ResolverTransportTCP,
	} {
		c := testConfig()
		c.Transport = transport
		cfg, err := clientConfig(c, 18126)
		if err != nil {
			t.Fatalf("%q: %v", transport, err)
		}
		if cfg.ResolverTransport != want {
			t.Errorf("%q: resolver transport %q, want %q", transport, cfg.ResolverTransport, want)
		}
	}
	// The micro-burst probes write a UDP socket of their own: off over TCP
	// even when asked for.
	c := testConfig()
	c.Transport = TransportTCP
	tuneForTest = func(cfg *config.ClientConfig) { cfg.MicroBurstTestEnabled, cfg.RecheckBurstTestEnabled = true, true }
	defer func() { tuneForTest = nil }()
	cfg, err := clientConfig(c, 18127)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MicroBurstTestEnabled || cfg.RecheckBurstTestEnabled {
		t.Error("micro-burst left on over TCP")
	}
}

func TestClientConfigRefusesWhatCannotWork(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"no resolver":       func(c *Config) { c.Resolvers = []string{" ", "not-an-ip"} },
		"no domain":         func(c *Config) { c.Domains = nil },
		"no key":            func(c *Config) { c.EncryptionKey = " " },
		"unknown method":    func(c *Config) { c.EncMethod = 9 },
		"unknown transport": func(c *Config) { c.Transport = "quic" },
	} {
		c := testConfig()
		mutate(&c)
		if _, err := clientConfig(c, 18125); err == nil {
			t.Errorf("%s: config accepted", name)
		}
	}
}

// A session that never comes up (nothing answers on the resolver) leaves
// WaitReady to the caller's deadline, and Stop ends the client within stopWait.
func TestWaitReadyGivesUpAndStopEnds(t *testing.T) {
	c := testConfig()
	c.Resolvers = []string{"127.0.0.1:9"} // discard port: no DNS answer ever
	c.LogLevel = "ERROR"
	h, err := Start(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = h.WaitReady(ctx)
	if err == nil || !strings.Contains(err.Error(), "no session") {
		t.Fatalf("WaitReady = %v, want the deadline", err)
	}
	start := time.Now()
	h.Stop()
	select {
	case <-h.Done():
	default:
		t.Fatalf("client still running %s after Stop", time.Since(start))
	}
}

// refusingResolver is a DNS server on loopback that answers every query at
// once with REFUSED, as the built-in resolvers answered the tunnel's probes
// within 0.15 s in a user's log of 2026-12-04.
func refusingResolver(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			reply := append([]byte(nil), buf[:n]...)
			reply[2] |= 0x80             // QR: a response
			reply[3] = reply[3]&0xf0 | 5 // RCODE: REFUSED
			reply[6], reply[7] = 0, 0    // no answers
			reply[8], reply[9] = 0, 0    // no authority
			reply[10], reply[11] = 0, 0  // no additional
			_, _ = pc.WriteTo(reply, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// No resolver carries the tunnel in two MTU rounds in a row: the client stops
// and WaitReady says so, long before the caller's deadline.
func TestWaitReadyEndsWhenNoResolverCarriesTheTunnel(t *testing.T) {
	c := testConfig()
	c.Resolvers = []string{refusingResolver(t)}
	c.Transport = TransportUDP
	c.LogLevel = "ERROR"
	h, err := Start(c)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	start := time.Now()
	err = h.WaitReady(ctx)
	took := time.Since(start)
	if !errors.Is(err, client.ErrNoResolverWorks) {
		t.Fatalf("WaitReady = %v after %s, want the client to give up", err, took.Round(100*time.Millisecond))
	}
	if took > 20*time.Second {
		t.Errorf("gave up after %s", took.Round(100*time.Millisecond))
	}
	t.Logf("gave up after %s", took.Round(100*time.Millisecond))
}
