/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayconf

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func TestScrubLine(t *testing.T) {
	cases := []struct{ in, want string }{
		// The two shapes seen on the device.
		{`[Error] app/dns: failed to retrieve response for a.example.org. > Post "https://192.0.2.1/dns-query": io: read/write on closed pipe`,
			`[Error] app/dns: failed to retrieve response for <domain> > Post "https://<ip>/dns-query": io: read/write on closed pipe`},
		{`[Error] app/dns: failed to retrieve response for b.example.net. > Post "https://[2001:db8::1]:443/dns-query": context deadline exceeded`,
			`[Error] app/dns: failed to retrieve response for <domain> > Post "https://<ip>:443/dns-query": context deadline exceeded`},
		// A URL with a host, user information, a path, a query and a fragment.
		{`GET "https://user:pw@cdn.example.net:8443/sub/abc123?token=xyz#frag" failed`,
			`GET "https://<domain>:8443/<path>?<query>" failed`},
		{`dial https://a.example.org/dns-query: timeout`, `dial https://<domain>/dns-query: timeout`},
		// Left alone: versions, Go paths, durations, file names, Go names,
		// clock times, single labels, abbreviations.
		{`[Warning] core: Xray 26.11.9 started`, `[Warning] core: Xray 26.11.9 started`},
		{`[Warning] transport/internet/splithttp: failed after 1.5s: *net.OpError: i/o timeout`,
			`[Warning] transport/internet/splithttp: failed after 1.5s: *net.OpError: i/o timeout`},
		{`[Error] app/router: failed to load geosite.dat: open: no such file (tun_darwin.go:123, io.EOF)`,
			`[Error] app/router: failed to load geosite.dat: open: no such file (tun_darwin.go:123, io.EOF)`},
		{`at 12:34:56 retry in 0.5ms, e.g. localhost or example`, `at 12:34:56 retry in 0.5ms, e.g. localhost or example`},
		// Names glued to punctuation, in any script, punycode.
		{`proxy/freedom: dial "a.example.org:443" (a.example.org) tcp:a.example.org:443 <a.example.org>, x@mail.example.com`,
			`proxy/freedom: dial "<domain>:443" (<domain>) tcp:<domain>:443 <<domain>>, x@<domain>`},
		{`names xn--80ak6aa92e.xn--p1ai пример.рф bücher.example _dns.resolver.arpa WWW.Example.COM`,
			`names <domain> <domain> <domain> <domain> <domain>`},
		// Addresses in every form.
		{`192.0.2.1:53 [2001:db8::1]:443 tcp:2001:db8::1 ::ffff:192.0.2.1 fe80::1%en0 at 2001:db8::7.`,
			`<ip>:53 <ip>:443 tcp:<ip> <ip> <ip> at <ip>.`},
	}
	for _, tc := range cases {
		if got := ScrubLine(tc.in); got != tc.want {
			t.Errorf("ScrubLine(%q)\n  = %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

// The runtime's own lines (xray_runtime.go, xrayreset) come out of the
// scrubber as they went in.
func TestScrubLeavesOwnLines(t *testing.T) {
	lines := []string{
		`started: Xray 26.11.9, 4 outbound(s), tun inbound "socks", 2 secret(s) masked in this log`,
		`stopped after 1m30s: up 1024 B, down 2048 B`,
		`server names: 2, resolved via doh`,
		`server address: 2 from doh (server names via doh)`,
		`[Error] not started (-1): config has no tun inbound`,
		`traffic counters unavailable: the config has no stats section or policy`,
		`asleep 61 s, closed 2 connection(s)`,
		`asleep 125 s, a network change has closed the connections already`,
		`network changed: closed 3 connection(s)`,
		`network changed: the same network back, connections kept`,
		`network changed: none`,
	}
	for _, l := range lines {
		if got := ScrubLine(l); got != l {
			t.Errorf("own line changed:\n  %q\n→ %q", l, got)
		}
	}
}

// Random lines built from made-up hosts and addresses in every glue never
// keep any of them.
func TestScrubNeverLeaksHosts(t *testing.T) {
	domains := []string{"a.example.org", "a.example.org.", "Mixed.Example.COM", "deep.sub.example.co.uk",
		"xn--80ak6aa92e.xn--p1ai", "пример.рф", "bücher.example", "1st.example.net", "_srv._tcp.example.org",
		"cdn-7.example.io", "x.y.museum", "a.bc"}
	v4s := []string{"192.0.2.1", "198.51.100.254", "203.0.113.7", "10.0.0.1", "8.8.8.8"}
	v6s := []string{"2001:db8::1", "2001:db8:0:0:1:2:3:4", "fe80::1", "::ffff:192.0.2.9", "2001:db8::abcd:ef01"}
	glue := []string{"%s", `"%s"`, "(%s)", "<%s>", "%s,", "%s.", "for %s.", "%s:443", "tcp:%s:443",
		"udp:%s:53", "https://%s/dns-query", "https://%s:8443/p?q=%s", "x@%s", "'%s'", "[%s]", "%s;"}
	v6glue := []string{"%s", "[%s]:443", "tcp:[%s]:53", "https://[%s]/dns-query", "(%s)", `"%s"`, "at %s.", "%s,"}
	words := []string{"app/dns:", "failed", "to", "dial", "> Post", "context deadline exceeded", "io: read/write on closed pipe", "[Error]"}

	r := rand.New(rand.NewSource(20261213))
	for range 5000 {
		var parts, secrets []string
		for range 1 + r.Intn(5) {
			parts = append(parts, words[r.Intn(len(words))])
			switch r.Intn(3) {
			case 0:
				h := domains[r.Intn(len(domains))]
				g := glue[r.Intn(len(glue))]
				parts = append(parts, strings.ReplaceAll(g, "%s", h))
				secrets = append(secrets, strings.TrimSuffix(h, "."))
			case 1:
				h := v4s[r.Intn(len(v4s))]
				g := glue[r.Intn(len(glue))]
				parts = append(parts, strings.ReplaceAll(g, "%s", h))
				secrets = append(secrets, h)
			default:
				h := v6s[r.Intn(len(v6s))]
				g := v6glue[r.Intn(len(v6glue))]
				parts = append(parts, strings.ReplaceAll(g, "%s", h))
				secrets = append(secrets, h)
			}
		}
		sep := []string{" ", "", ": ", " > "}[r.Intn(4)]
		line := strings.Join(parts, sep)
		got := ScrubLine(line)
		for _, s := range secrets {
			if strings.Contains(strings.ToLower(got), strings.ToLower(s)) {
				t.Fatalf("leaked %q\n  in  %q\n  out %q", s, line, got)
			}
		}
	}
}

// Identical lines: one per second, the dropped ones counted into the next.
func TestRepeatLimiter(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	start := now
	l := &RepeatLimiter{every: xrayRepeatEvery, now: func() time.Time { return now }}
	at := func(d time.Duration) { now = start.Add(d) }
	steps := []struct {
		at         time.Duration
		line, want string
	}{
		{0, "A", "A"},
		{time.Millisecond, "A", ""},
		{2 * time.Millisecond, "B", "B"},
		{3 * time.Millisecond, "A", ""},
		{999 * time.Millisecond, "A", ""},
		{time.Second, "A", "A (+3 identical suppressed)"},
		{time.Second + 2*time.Millisecond, "B", "B"},
		{-time.Hour, "A", "A"}, // the clock set back lets it through
	}
	for _, s := range steps {
		at(s.at)
		if got := l.Pass(s.line); got != s.want {
			t.Errorf("at %v pass(%q) = %q, want %q", s.at, s.line, got, s.want)
		}
	}
	// Bounded: many distinct lines do not grow it past repeatKeys.
	for i := range 3 * repeatKeys {
		at(time.Duration(i) * time.Microsecond)
		l.Pass(fmt.Sprint("line ", i))
	}
	if n := len(l.seen); n > repeatKeys {
		t.Errorf("following %d lines, cap %d", n, repeatKeys)
	}
}
