// wgkeybot additions to the vendored MasterDnsVPN config package (not upstream).

package config

import (
	"fmt"
	"strings"
)

// ParseResolverList parses resolver entries in the forms client_resolvers.txt
// takes (IP, IP:PORT, CIDR, CIDR:PORT, [IPv6]:PORT) without a file. Entries
// that do not parse are skipped, as in the file.
func ParseResolverList(entries []string) ([]ResolverAddress, map[string]int) {
	return parseResolverLines(entries)
}

// ResolverTransport values: how the client reaches its resolvers. Upstream
// speaks UDP only; "tcp" is DNS over TCP (client/tcp_dns_wgkeybot.go).
const (
	ResolverTransportUDP = "udp"
	ResolverTransportTCP = "tcp"
)

// FinalizeClientConfig validates and normalises an in-memory config the way
// LoadClientConfig does for a file. With Resolvers already set it reads no
// resolver file (see the wgkeybot note in finalizeClientConfig).
func FinalizeClientConfig(cfg ClientConfig) (ClientConfig, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.ResolverTransport)) {
	case "", ResolverTransportUDP:
		cfg.ResolverTransport = ResolverTransportUDP
	case ResolverTransportTCP:
		cfg.ResolverTransport = ResolverTransportTCP
		// The micro-burst probes write their own UDP socket.
		cfg.MicroBurstTestEnabled = false
		cfg.RecheckBurstTestEnabled = false
	default:
		return cfg, fmt.Errorf("invalid RESOLVER_TRANSPORT: %q", cfg.ResolverTransport)
	}
	return finalizeClientConfig(cfg)
}
