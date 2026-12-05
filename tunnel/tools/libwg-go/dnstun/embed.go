// wgkeybot embedding of the vendored MasterDnsVPN client (not upstream).
//
// The packages under dnstun/ are the client side of MasterDnsVPN
// (github.com/masterking32/MasterDnsVPN, release v2026.11.18.210322-7198b45,
// MIT, see LICENSE) with the import paths rewritten and small patches, each
// marked "wgkeybot:": the protect hook (client/protected_socket.go), the
// console writer (logger/logger.go), in-memory resolvers and the
// RESOLVER_TRANSPORT field (config/client.go), the listener-ready mark
// (client/tcp_listener.go), the DNS-over-TCP branches
// (client/async_runtime.go, tunnel_runtime.go, mtu.go, prober_udp.go), and
// giving up after MTU rounds with no resolver (client/client.go). The
// additions live in *_wgkeybot.go files. Upstream's tests, server and cmd/
// are not vendored. The
// wire packages (vpnproto, enums, security, arq) did not change from
// v2026.05.10 to v2026.11.18, and the 11.18 client was seen working against
// both servers on 2026-12-03.

// Package dnstun raises a DNS tunnel on demand as a side channel: a loopback
// listener whose TCP streams leave as DNS queries through the resolvers the
// caller names, for the few small HTTPS requests the app has to make when a
// whitelist leaves it nothing but the operator's own DNS. It is not a data
// path: a session takes tens of seconds to come up and carries kilobytes.
package dnstun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun/client"
	"golang.zx2c4.com/wireguard/android/dnstun/config"
)

// Config is what the app knows about the tunnel server and the network it is on.
type Config struct {
	// Domains are the tunnel domains, the server's DOMAIN.
	Domains []string
	// EncryptionKey is the server's key (its encrypt_key.txt).
	EncryptionKey string
	// EncMethod must match the server's DATA_ENCRYPTION_METHOD:
	// 0 none, 1 XOR, 2 ChaCha20, 3/4/5 AES-128/192/256.
	EncMethod int
	// Resolvers are the recursive resolvers the queries go through, in the
	// forms client_resolvers.txt takes: IP, IP:PORT, CIDR[:PORT], [IPv6]:PORT.
	// Under a whitelist only the operator's own resolvers answer (RTK,
	// 2026-12-03: 8.8.8.8 and 77.88.8.8 silent), so the caller puts the current
	// network's DNS servers first.
	Resolvers []string
	// Forward: the server runs PROTOCOL_TYPE "TCP" and sends every stream to
	// its FORWARD_IP:FORWARD_PORT, so the local listener is a raw TCP port, not
	// SOCKS5. That pins the exit to one host (our API) instead of handing a
	// SOCKS proxy to whoever reads the key out of the app.
	Forward bool
	// LogLevel is DEBUG, INFO, WARN or ERROR; "" means INFO.
	LogLevel string
	// MaxDownloadMTU caps the payload of one DNS answer; 0 means
	// DefaultMaxDownloadMTU.
	MaxDownloadMTU int
	// TicketFile keeps the TLS session tickets of requests through the tunnel
	// across restarts (ticketCache), in the app's private files; "" keeps them
	// for the process only.
	TicketFile string
	// Transport is how the queries reach the resolvers: TransportUDP,
	// TransportTCP (DNS over TCP, client/tcp_dns_wgkeybot.go), or
	// TransportAuto (""), which Side takes as both at once, keeping whichever
	// gets a session first, and Start as UDP.
	Transport string
}

// Transport values.
const (
	TransportAuto = "auto"
	TransportUDP  = "udp"
	TransportTCP  = "tcp"
)

// DefaultMaxDownloadMTU caps a DNS answer's payload at upstream's built-in
// 500 bytes. Measured on 2026-12-03 with the real config import (Pixel, one
// hotspot resolver): the MTU test accepted 1100 and 3375 alike, and then with
// either ceiling the first answer never came in 60 s (3 runs of 3); at 500 the
// import passed every time, 20-24 s from a cold start. A short probe passes
// answers that a stream of them does not.
const DefaultMaxDownloadMTU = 500

// clientConfig turns c into a finalized upstream config for a listener on
// 127.0.0.1:port. Everything that would write a file or read stdin is off:
// the process is an Android app with no working directory of its own. The
// micro-burst qualification is off too: on a single hotspot resolver
// (2026-12-03) it turned down the resolver the MTU test had just accepted,
// and the first round ended with "no valid connections", 41 s lost; the side
// channel carries a few kilobytes, so burst throughput says nothing it needs.
func clientConfig(c Config, port int) (config.ClientConfig, error) {
	cfg := config.DefaultClientConfig()
	cfg.Domains = c.Domains
	cfg.EncryptionKey = strings.TrimSpace(c.EncryptionKey)
	cfg.DataEncryptionMethod = c.EncMethod
	cfg.ProtocolType = "SOCKS5"
	if c.Forward {
		cfg.ProtocolType = "TCP"
	}
	switch c.Transport {
	case "", TransportAuto, TransportUDP:
		cfg.ResolverTransport = config.ResolverTransportUDP
	case TransportTCP:
		cfg.ResolverTransport = config.ResolverTransportTCP
	default:
		return cfg, fmt.Errorf("dnstun: unknown transport %q", c.Transport)
	}
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = port
	if c.LogLevel != "" {
		cfg.LogLevel = c.LogLevel
	}

	cfg.LocalDNSEnabled = false
	cfg.LocalDNSCachePersist = false
	cfg.AutoSaveRankedResolvers = false
	cfg.SaveMTUServersToFile = false
	cfg.InteractiveStatsEnabled = false
	cfg.RuntimeStatsIntervalSeconds = 0
	cfg.MicroBurstTestEnabled = false
	cfg.RecheckBurstTestEnabled = false

	cfg.MinDownloadMTU = 200
	cfg.MaxDownloadMTU = DefaultMaxDownloadMTU
	if c.MaxDownloadMTU > 0 {
		cfg.MaxDownloadMTU = c.MaxDownloadMTU
	}

	entries := make([]string, 0, len(c.Resolvers))
	for _, r := range c.Resolvers {
		if r = strings.TrimSpace(r); r != "" {
			entries = append(entries, r)
		}
	}
	cfg.Resolvers, cfg.ResolverMap = config.ParseResolverList(entries)
	if len(cfg.Resolvers) == 0 {
		return cfg, errors.New("dnstun: no usable resolver")
	}
	// Every resolver is probed at once. Upstream tests 16 at a time, so with
	// the 33 built in (2026-12-05) and the network's own a round on a network
	// that drops them all would take three probe timeouts instead of one, and
	// two such rounds (client.SetNoValidRoundsLimit) would outlast the caller.
	// A start is no slower: the session comes up once 4 resolvers pass
	// (FastStart), and the list puts the network's own and the fastest first.
	cfg.MTUTestParallelism = max(cfg.MTUTestParallelism, len(cfg.Resolvers))
	if tuneForTest != nil {
		tuneForTest(&cfg)
	}
	return config.FinalizeClientConfig(cfg)
}

// tuneForTest lets the live tests try upstream settings without a rebuild.
var tuneForTest func(*config.ClientConfig)

// Handle is one running tunnel.
type Handle struct {
	app     *client.Client
	cancel  context.CancelFunc
	addr    string
	forward bool
	tickets *ticketCache
	done    chan struct{}
	runErr  error
}

// ErrConfig: the Config cannot work (no resolver, domain or key, an unknown
// method); retrying it will not help.
var ErrConfig = errors.New("dnstun: bad config")

// noValidRounds is how many MTU rounds in a row in which no resolver carried
// the tunnel end a client, so WaitReady fails then instead of at the caller's
// deadline (client/give_up_wgkeybot.go): about 17 s on 2026-12-04, when every
// round took the operator's resolvers 8 s to fail, against the 45 s the app
// waited before.
const noValidRounds = 2

func init() { client.SetNoValidRoundsLimit(noValidRounds) }

// Start brings the client up on a free loopback port and returns at once; the
// session is not there yet (WaitReady).
func Start(c Config) (*Handle, error) {
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, fmt.Errorf("dnstun: pick a port: %w", err)
	}
	cfg, err := clientConfig(c, port)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConfig, err)
	}
	// Bootstrap fails only on what the config says (a key the method cannot
	// use, a connection map it cannot build), so that is ErrConfig too.
	app, err := client.BootstrapLoadedConfig(cfg, "")
	if err != nil {
		return nil, fmt.Errorf("%w: bootstrap: %v", ErrConfig, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Handle{
		app:     app,
		cancel:  cancel,
		addr:    net.JoinHostPort("127.0.0.1", fmt.Sprint(port)),
		forward: c.Forward,
		tickets: ticketCacheFor(c.TicketFile),
		done:    make(chan struct{}),
	}
	go func() {
		defer close(h.done)
		h.runErr = app.Run(ctx)
		app.Forget()
	}()
	return h, nil
}

// Addr is the loopback listener: SOCKS5, or a raw TCP port with Forward.
func (h *Handle) Addr() string { return h.addr }

// readyPoll is how often WaitReady looks for the listener (a map lookup): a
// session can be up 0.6 s after Start, so a coarse poll would be a visible
// share of the wait. A var for tests.
var readyPoll = 20 * time.Millisecond

// WaitReady waits for the session: the client opens its loopback listener
// only once the session is initialized, after the MTU tests (upstream
// Client.Run), so an open listener is the sign (client.Listening).
func (h *Handle) WaitReady(ctx context.Context) error {
	t := time.NewTicker(readyPoll)
	defer t.Stop()
	for {
		if h.app.Listening() {
			return nil
		}
		select {
		case <-h.done:
			if h.runErr != nil {
				return fmt.Errorf("dnstun: client stopped: %w", h.runErr)
			}
			return errors.New("dnstun: client stopped before the session came up")
		case <-ctx.Done():
			return fmt.Errorf("dnstun: no session: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// tunnelTLSCurves is the key exchange of TLS through the tunnel, where the way
// up holds 125 bytes a query and the way down 500 bytes an answer. Measured against
// key.shadowgate.online on 2026-12-03: Go's default ClientHello carries an
// X25519MLKEM768 key share, 1573 bytes up (13 queries) and 4864 down; with
// X25519 alone 345 up and 3775 down (the rest is Let's Encrypt's long chain,
// which older Androids need). A resumed handshake takes 369 bytes down, so
// sessions keep their tickets (Config.TicketFile, ticketCache).
var tunnelTLSCurves = []tls.CurveID{tls.X25519}

// HTTPClient makes requests through the tunnel. Over SOCKS5 the host name goes
// to the server to resolve, so nothing about the target is looked up on the
// local network. With Forward every connection goes to the server's fixed
// target whatever the URL says, and TLS still checks the URL's host.
func (h *Handle) HTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			CurvePreferences:   tunnelTLSCurves,
			ClientSessionCache: h.tickets,
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          1,
		IdleConnTimeout:       30 * time.Second,
	}
	if h.forward {
		addr := h.addr
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	} else {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: h.addr})
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// stopWait bounds Stop: upstream sends a one-second close burst on the way
// out, and a JNI caller must not hang on a wedged resolver socket.
var stopWait = 5 * time.Second

// Stop ends the session and waits (at most stopWait) for the client to go.
func (h *Handle) Stop() {
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(stopWait):
	}
}

// Done is closed once the client has stopped.
func (h *Handle) Done() <-chan struct{} { return h.done }

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}
