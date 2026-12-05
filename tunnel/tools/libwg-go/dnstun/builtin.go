// wgkeybot (not upstream).

package dnstun

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// The built-in tunnel: the server's domain, its key and method, and the open
// resolvers that reached it, for the app's fallback when our API cannot be
// reached directly. The ten resolvers are the best of 41 by round trip in
// three runs on the Pixel on 2026-12-03 (info/dnstun-20261203); through them
// a config import took about 3 s where the hotspot's own resolver took 20-24.
//
// They are kept masked (builtin_data.go, written by builtin_gen.go), so that
// neither the source nor strings(1) of the library shows them. That is
// obfuscation, not secrecy: whoever runs the code can read them, and the
// app has to.

type builtinTunnel struct {
	Domains   []string `json:"domains"`
	Key       string   `json:"key"`
	Method    int      `json:"method"`
	Resolvers []string `json:"resolvers"`
	// Gate is the reserve connection's way out of the tunnel (dnstun-gate):
	// IP:port on the tunnel server's host, which its SOCKS5 exit reaches.
	Gate string `json:"gate"`
	// Mirror is the host name of our API's second address, the same server
	// behind a CDN (api_route.go in the library, ApiRoute in the app; since
	// 2026-12-05). Kept here, masked, so that the source does not name it
	// either (the user's call, 2026-12-05).
	Mirror string `json:"mirror"`
}

// MaskBuiltin XORs data with a stream derived from seed; masking twice gives
// the data back. builtin_gen.go masks with it, Builtin unmasks.
func MaskBuiltin(seed, data []byte) []byte {
	out := make([]byte, len(data))
	var block [sha256.Size]byte
	for i := range data {
		if i%sha256.Size == 0 {
			h := sha256.New()
			h.Write([]byte("wgkeybot dnstun builtin v1"))
			h.Write(seed)
			var n [4]byte
			binary.BigEndian.PutUint32(n[:], uint32(i/sha256.Size))
			h.Write(n[:])
			h.Sum(block[:0])
		}
		out[i] = data[i] ^ block[i%sha256.Size]
	}
	return out
}

var builtinOnce = sync.OnceValues(func() (builtinTunnel, error) {
	var b builtinTunnel
	if err := json.Unmarshal(MaskBuiltin(builtinSeed, builtinBlob), &b); err != nil {
		return b, errors.New("dnstun: built-in tunnel unreadable")
	}
	if len(b.Domains) == 0 || b.Key == "" || len(b.Resolvers) == 0 {
		return b, errors.New("dnstun: built-in tunnel incomplete")
	}
	return b, nil
})

// Builtin is the built-in tunnel as a Config.
func Builtin() (Config, error) {
	b, err := builtinOnce()
	if err != nil {
		return Config{}, err
	}
	return Config{
		Domains:       append([]string(nil), b.Domains...),
		EncryptionKey: b.Key,
		EncMethod:     b.Method,
		Resolvers:     append([]string(nil), b.Resolvers...),
	}, nil
}

// BuiltinGate is the address of the built-in tunnel's gate (dnstun-gate), the
// SOCKS5 target of the app's reserve connection.
func BuiltinGate() (string, error) {
	b, err := builtinOnce()
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddrPort(b.Gate); err != nil {
		return "", errors.New("dnstun: built-in tunnel has no gate")
	}
	return b.Gate, nil
}

// mirrorHost is what a mirror host name may look like: labels of letters,
// digits and hyphens, at least one dot, no scheme, port or path.
var mirrorHost = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidMirrorHost says whether h can be the mirror's host name.
func ValidMirrorHost(h string) bool { return mirrorHost.MatchString(h) }

// BuiltinMirror is the host name of our API's mirror (see builtinTunnel).
func BuiltinMirror() (string, error) {
	b, err := builtinOnce()
	if err != nil {
		return "", err
	}
	if !ValidMirrorHost(b.Mirror) {
		return "", errors.New("dnstun: built-in tunnel has no mirror")
	}
	return b.Mirror, nil
}

// RedactMirror replaces the API mirror's host name, in any case, with
// "<mirror>" and touches nothing else: every line the library logs goes
// through it (AndroidLogger), since a resolver or a dial names the host it
// was asked for. RedactBuiltin is for the tunnel client's own lines, whose
// resolver addresses it renames too.
func RedactMirror(line string) string {
	re := mirrorRedaction()
	if re == nil {
		return line
	}
	return re.ReplaceAllLiteralString(line, "<mirror>")
}

var mirrorRedaction = sync.OnceValue(func() *regexp.Regexp {
	m, err := BuiltinMirror()
	if err != nil {
		return nil
	}
	return regexp.MustCompile(`(?i)` + regexp.QuoteMeta(m))
})

// WithBuiltin completes c from the built-in tunnel: with no domains of its
// own c takes the built-in server (domains, key, method), and the built-in
// resolvers always follow c's own, which the app makes the current network's
// DNS servers. Those come first: on a hotspot the operator's resolver carried
// the tunnel, while RTK's answer SERVFAIL for our zone (2026-12-03) and the
// MTU test drops them in a fraction of a second.
func WithBuiltin(c Config) (Config, error) {
	b, err := Builtin()
	if err != nil {
		return c, err
	}
	if len(c.Domains) == 0 {
		c.Domains, c.EncryptionKey, c.EncMethod = b.Domains, b.EncryptionKey, b.EncMethod
	}
	seen := map[string]bool{}
	var resolvers []string
	for _, r := range append(append([]string(nil), c.Resolvers...), b.Resolvers...) {
		r = strings.TrimSpace(r)
		k := resolverIdentity(r)
		if r == "" || seen[k] {
			continue
		}
		seen[k] = true
		resolvers = append(resolvers, r)
	}
	c.Resolvers = resolvers
	return c, nil
}

// resolverIdentity tells "1.2.3.4" and "1.2.3.4:53" for the same resolver.
func resolverIdentity(r string) string {
	if ap, err := netip.ParseAddrPort(r); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	if a, err := netip.ParseAddr(r); err == nil {
		return netip.AddrPortFrom(a.Unmap(), 53).String()
	}
	return r
}

// RedactBuiltin replaces the built-in domain, resolvers and gate in a log line
// with stand-ins: the domain with "<tunnel>", resolver i with "builtin#i" (its
// place in the built-in list, so a journal still tells them apart), the gate's
// address with "<gate>" (the client logs each SOCKS5 CONNECT's target), the
// API's mirror with "<mirror>" (a failed request to it names the host). The client
// logs both (session.go: "Session init attempt with <domain> and resolver
// <resolver>"), and the journal export would otherwise hand out what the
// source masks.
func RedactBuiltin(line string) string {
	re, names := builtinRedaction()
	if re == nil {
		return line
	}
	return re.ReplaceAllStringFunc(line, func(m string) string { return names[strings.ToLower(m)] })
}

var builtinRedaction = sync.OnceValues(func() (*regexp.Regexp, map[string]string) {
	b, err := builtinOnce()
	if err != nil {
		return nil, nil
	}
	names := map[string]string{}
	for _, d := range b.Domains {
		names[strings.ToLower(d)] = "<tunnel>"
	}
	for i, r := range b.Resolvers {
		names[strings.ToLower(r)] = fmt.Sprintf("builtin#%d", i+1)
	}
	if ap, err := netip.ParseAddrPort(b.Gate); err == nil {
		names[strings.ToLower(ap.Addr().String())] = "<gate>"
	}
	if ValidMirrorHost(b.Mirror) {
		names[strings.ToLower(b.Mirror)] = "<mirror>"
	}
	values := make([]string, 0, len(names))
	for v := range names {
		values = append(values, regexp.QuoteMeta(v))
	}
	// Longest first: the alternation takes the first that matches. The word
	// boundaries keep 10.2.3.4 from matching inside 110.2.3.4.
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return regexp.MustCompile(`(?i)\b(?:` + strings.Join(values, "|") + `)\b`), names
})
