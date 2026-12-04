package dnstun

import (
	"context"
	"strings"
	"testing"
	"time"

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
