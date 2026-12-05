package dnsgate

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TargetPolicy says where the gate sends datagrams, and from where it takes
// streams.
//
// The streams come out of the DNS tunnel server on this same host, whose SOCKS5
// exit refuses loopback (seen 2026-12-05: "not allowed by ruleset" for
// 127.0.0.1) but connects to the host's own public address. So the gate
// listens there and takes a stream only from an address of this host; the
// firewall keeps the port shut from outside as well.
//
// Targets are what a TURN relay would send to: a TURN proxy server's port.
// Anything else — a private or loopback address, another port — is refused, so
// that whoever holds the tunnel's key does not get a UDP relay to anywhere,
// least of all to this host's own services.
type TargetPolicy struct {
	Ports []PortRange
	// Nets, when set, are the only networks targets may be in.
	Nets []netip.Prefix

	// localAddrs lists this host's addresses; nil: the interfaces'.
	localAddrs func() []netip.Addr
	// AnyAddress lets targets be any address, loopback included: for tests,
	// never on a server.
	AnyAddress bool
	cacheMu    sync.Mutex
	cache      []netip.Addr
	cacheAt    time.Time
}

type PortRange struct{ Lo, Hi uint16 }

func ParsePorts(s string) ([]PortRange, error) {
	var out []PortRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || a == 0 {
			return nil, fmt.Errorf("port %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
				return nil, fmt.Errorf("port range %q", part)
			}
		}
		out = append(out, PortRange{uint16(a), uint16(b)})
	}
	if len(out) == 0 {
		return nil, errors.New("no port")
	}
	return out, nil
}

func ParseNets(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("network %q", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Check returns the address target names if datagrams may go there.
func (p *TargetPolicy) Check(target string) (*net.UDPAddr, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, fmt.Errorf("%q is not IP:port", target)
	}
	a := ap.Addr().Unmap()
	if (!a.IsGlobalUnicast() || a.IsPrivate()) && !p.AnyAddress {
		return nil, fmt.Errorf("%s is not a public address", a)
	}
	if len(p.Nets) > 0 && !inAny(p.Nets, a) {
		return nil, fmt.Errorf("%s is outside the allowed networks", a)
	}
	allowed := false
	for _, r := range p.Ports {
		if ap.Port() >= r.Lo && ap.Port() <= r.Hi {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("port %d is not a TURN proxy port", ap.Port())
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, ap.Port())), nil
}

func inAny(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// SourceAllowed: does a stream from remote come from this host?
func (p *TargetPolicy) SourceAllowed(remote net.Addr) bool {
	tcp, ok := remote.(*net.TCPAddr)
	if !ok {
		return false
	}
	a, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, l := range p.local() {
		if l == a {
			return true
		}
	}
	return false
}

func (p *TargetPolicy) local() []netip.Addr {
	if p.localAddrs != nil {
		return p.localAddrs()
	}
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if p.cache != nil && time.Since(p.cacheAt) < time.Minute {
		return p.cache
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return p.cache
	}
	p.cache = p.cache[:0]
	for _, ad := range addrs {
		if n, ok := ad.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok {
				p.cache = append(p.cache, a.Unmap())
			}
		}
	}
	p.cacheAt = time.Now()
	return p.cache
}
