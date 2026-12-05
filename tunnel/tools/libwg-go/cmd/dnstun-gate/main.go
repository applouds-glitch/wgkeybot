// dnstun-gate carries the app's reserve connection from the DNS tunnel to a
// TURN proxy server (vk-turn-proxy's wrap-server).
//
// The DNS tunnel (MasterDnsVPN in SOCKS5 mode) carries TCP streams only, and
// WireGuard is datagrams. The app frames its datagrams on a stream through the
// tunnel to this gate, on the tunnel server's own host; the gate sends them on
// as UDP to the TURN proxy server named in the config (#@wgt:IPPort), and its
// answers back. Wire format and gate: package dnsgate; the app's half:
// dnstun_transport.go in libwg-go.
//
// Build and run (on the tunnel server's host, which reaches its own public
// address through the SOCKS exit; dnstun-gate.service is the unit):
//
//	cd tunnel/tools/libwg-go
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dnstun-gate ./cmd/dnstun-gate
//	dnstun-gate -listen 0.0.0.0:56100 -ports 56000
//
// The port must stay closed from outside (ufw on riga drops it by default);
// the gate also takes streams only from this host's own addresses.
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/android/dnsgate"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:56100", "TCP address the DNS tunnel's exit connects to")
	ports := flag.String("ports", "56000", "TURN proxy ports a stream may name, e.g. 56000,56002-56003")
	nets := flag.String("nets", "", "if set, the only networks a stream may name (CIDRs, comma-separated)")
	maxConns := flag.Int("max-conns", 256, "streams at once")
	flag.Parse()

	logger := log.New(os.Stderr, "", 0)
	pr, err := dnsgate.ParsePorts(*ports)
	if err != nil {
		logger.Fatalf("-ports: %v", err)
	}
	ns, err := dnsgate.ParseNets(*nets)
	if err != nil {
		logger.Fatalf("-nets: %v", err)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Fatal(err)
	}
	g := &dnsgate.Gate{
		Policy:       dnsgate.TargetPolicy{Ports: pr, Nets: ns},
		Log:          logger,
		MaxConns:     *maxConns,
		HelloTimeout: 60 * time.Second,
		IdleTimeout:  180 * time.Second,
		WriteTimeout: 60 * time.Second,
	}
	logger.Printf("dnstun-gate on %s, ports %s", l.Addr(), *ports)
	logger.Fatal(g.Serve(l))
}
