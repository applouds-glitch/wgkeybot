// wgkeybot (not upstream).

// Package xrayserver resolves the address of the VLESS server the running Xray
// config names over DNS-over-HTTPS, and remembers which of its addresses
// answered.
//
// WHY (2026-12-12, the user's call after reading Happ 4.14's
// server-address-resolve-enable): Xray dials its server by the name in the
// config, and our system dialer (xraySystemDialer in the root package) used to
// resolve every name with plain DNS to the physical network's servers — the
// operator's. A name the operator does not like comes back as no answer or, worse,
// as a wrong one that looks like success, so a fallback that only steps in on
// failure cannot help: the server's own names go to DoH first, and to the
// network's DNS only when DoH gives nothing. Names that are not the server's
// (direct destinations of the routing profile, sites the user opens) stay with
// the network's DNS, which knows the CDN node nearest to the user.
//
// Pure Go, no cgo and no Xray import: `go test ./xrayserver/` runs on macOS.
package xrayserver

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Lookup resolves a name. It must not name the host in its error: the root
// package logs what Book returns, and the server's name stays out of the journal.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

// Source says which resolver an answer came from, for the log.
type Source string

const (
	SourceDoH    Source = "DoH"
	SourceSystem Source = "network DNS"
)

// Defaults for New. Vars, not consts, so tests can shrink them.
var (
	// DoHTTL is how long a DoH answer is used: the resolver here does not
	// read the record's TTL, and server addresses change seldom; a network
	// event forgets it sooner (Epoch).
	DoHTTL = 10 * time.Minute
	// SystemTTL is how long an answer of the network's DNS — the fallback
	// after DoH gave nothing — is used before DoH is asked again.
	SystemTTL = time.Minute
)

// ErrNoAddress is what Resolve returns when neither resolver gave an address.
var ErrNoAddress = errors.New("no address for the server's name from DoH or the network's DNS")

// Mode chooses the resolvers for the server's names.
type Mode int

const (
	// ModeDoH: DoH first, the network's DNS when DoH gives nothing. The default.
	ModeDoH Mode = iota
	// ModeSystem: the network's DNS alone, as before 2026-12-12 (a bench knob).
	ModeSystem
)

// ParseMode reads the start option; anything but "system" is ModeDoH.
func ParseMode(s string) Mode {
	if strings.EqualFold(strings.TrimSpace(s), "system") {
		return ModeSystem
	}
	return ModeDoH
}

func (m Mode) String() string {
	if m == ModeSystem {
		return "system"
	}
	return "doh"
}

// Book holds the server's names of one running config and what was learned
// about their addresses. The zero value is not usable; see New.
type Book struct {
	doh, system Lookup
	// epoch names the network and its resolvers; an answer or an order
	// learned under another epoch is forgotten.
	epoch func() string
	now   func() time.Time

	mu       sync.Mutex
	mode     Mode
	hosts    map[string]bool
	entries  map[string]*entry
	inflight map[string]*lookup
}

type entry struct {
	addrs  []netip.Addr // the order to dial in
	source Source
	until  time.Time
	epoch  string
}

type lookup struct {
	done   chan struct{}
	addrs  []netip.Addr
	source Source
	err    error
}

// New makes a Book that resolves with doh and system and forgets what it
// learned whenever epoch changes.
func New(doh, system Lookup, epoch func() string) *Book {
	return &Book{
		doh:      doh,
		system:   system,
		epoch:    epoch,
		now:      time.Now,
		hosts:    map[string]bool{},
		entries:  map[string]*entry{},
		inflight: map[string]*lookup{},
	}
}

// Reset starts over with the names of a new config (nil: none, Xray stopped).
// Lookups in flight finish for their own callers and are not kept.
func (b *Book) Reset(hosts []string, mode Mode) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mode = mode
	b.hosts = map[string]bool{}
	for _, h := range hosts {
		b.hosts[normalize(h)] = true
	}
	b.entries = map[string]*entry{}
	b.inflight = map[string]*lookup{}
}

// Has says whether host is one of the server's names.
func (b *Book) Has(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hosts[normalize(host)]
}

// Resolve returns the addresses of one of the server's names in the order to
// dial them — the one that answered last first, IPv4 before IPv6 otherwise —
// and the resolver they came from. fresh is true when this call asked a
// resolver (for a log line once per answer, not once per dial). Callers asking
// for the same name at once share one lookup. The slice is the caller's own.
func (b *Book) Resolve(ctx context.Context, host string) (addrs []netip.Addr, source Source, fresh bool, err error) {
	host = normalize(host)
	b.mu.Lock()
	epoch := b.epoch()
	if e := b.entries[host]; e != nil && e.epoch == epoch && b.now().Before(e.until) {
		out := slices.Clone(e.addrs)
		b.mu.Unlock()
		return out, e.source, false, nil
	}
	if l := b.inflight[host]; l != nil {
		b.mu.Unlock()
		select {
		case <-l.done:
		case <-ctx.Done():
			return nil, "", false, ctx.Err()
		}
		if l.err != nil {
			return nil, "", false, l.err
		}
		return slices.Clone(l.addrs), l.source, false, nil
	}
	l := &lookup{done: make(chan struct{})}
	b.inflight[host] = l
	mode := b.mode
	b.mu.Unlock()

	l.addrs, l.source, l.err = b.ask(ctx, host, mode)

	b.mu.Lock()
	if b.inflight[host] == l {
		delete(b.inflight, host)
		// Stored only under the epoch it was asked in: an answer from the
		// network just left would be dialled on the new one.
		if l.err == nil && b.hosts[host] && b.epoch() == epoch {
			ttl := DoHTTL
			if l.source == SourceSystem {
				ttl = SystemTTL
			}
			b.entries[host] = &entry{addrs: l.addrs, source: l.source, until: b.now().Add(ttl), epoch: epoch}
		}
	}
	b.mu.Unlock()
	close(l.done)
	if l.err != nil {
		return nil, "", false, l.err
	}
	return slices.Clone(l.addrs), l.source, true, nil
}

func (b *Book) ask(ctx context.Context, host string, mode Mode) ([]netip.Addr, Source, error) {
	if mode == ModeDoH && b.doh != nil {
		if addrs := usable(b.doh(ctx, host)); len(addrs) > 0 {
			return addrs, SourceDoH, nil
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
	}
	if b.system != nil {
		if addrs := usable(b.system(ctx, host)); len(addrs) > 0 {
			return addrs, SourceSystem, nil
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
	}
	return nil, "", ErrNoAddress
}

// usable drops what cannot be a server (unspecified, loopback, private ranges
// a poisoned answer points at) and duplicates, and puts IPv4 first: a network
// without an IPv6 route is the common case on Russian mobile networks.
func usable(addrs []netip.Addr, err error) []netip.Addr {
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
			a.IsLinkLocalUnicast() || a.IsMulticast() || slices.Contains(out, a) {
			continue
		}
		out = append(out, a)
	}
	slices.SortStableFunc(out, func(x, y netip.Addr) int {
		switch {
		case x.Is4() && !y.Is4():
			return -1
		case !x.Is4() && y.Is4():
			return 1
		}
		return 0
	})
	return out
}

// Good puts addr first for host: the next dial tries it before the rest.
// Happ pings every address of the name at connect and takes the fastest; the
// address that just carried a connection is the same knowledge, for free.
func (b *Book) Good(host string, addr netip.Addr) {
	b.reorder(host, addr, true)
}

// Bad moves addr to the end for host, behind the ones not yet tried: one a
// whitelist drops costs a full connect timeout, and a name that answers with
// several addresses would otherwise open with it again on every dial.
func (b *Book) Bad(host string, addr netip.Addr) {
	b.reorder(host, addr, false)
}

func (b *Book) reorder(host string, addr netip.Addr, first bool) {
	host = normalize(host)
	addr = addr.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[host]
	if e == nil || e.epoch != b.epoch() {
		return
	}
	i := slices.Index(e.addrs, addr)
	if i < 0 {
		return
	}
	// A new slice: callers hold clones, but keep the stored one immutable
	// all the same.
	rest := slices.Delete(slices.Clone(e.addrs), i, i+1)
	if first {
		e.addrs = append([]netip.Addr{addr}, rest...)
	} else {
		e.addrs = append(rest, addr)
	}
}

func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
