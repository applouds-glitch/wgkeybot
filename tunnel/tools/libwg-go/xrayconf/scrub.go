/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayconf

// Keeping destinations out of the journal (ported from the iOS client's
// log_scrub.go, 2026-12-13). Xray's own error lines name what the user visits
// and where the profile's resolvers are — "app/dns: failed to retrieve
// response for <a site>. > Post "https://<resolver IP>/dns-query": …" — and
// the journal the user exports (PersistentLog) must carry neither. The
// Redactor masks only the config's secrets, so every line the Xray runtime
// writes (xrayWrite) is also scrubbed here: domain names, IP addresses and
// URLs are replaced by placeholders, the rest of the line — module path,
// severity, the error text — stays.
//
// Why a scrubber over the whole line and not an allow-list of Xray messages
// known to be safe: an allow-list is safe only for messages someone has read,
// and Xray has hundreds, in a version that moves; withholding the rest would
// hide exactly the unexpected error one needs on the device. The scrubber
// does not depend on the message: whatever Xray says, the shapes a host can
// take in text are replaced. It errs towards masking: a Go qualified name or
// a file name that looks like a domain becomes <domain> unless it is one of
// the shapes no real domain can have (fileExtensions, goQualified).
//
// Applied to the runtime's own lines too: they are built without addresses
// (tests hold them to it), and scrubbing them as well means a future line
// that quotes an Xray error — a start failure, Stop's close error, a panic —
// cannot leak either.

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	phDomain = "<domain>"
	phIP     = "<ip>"
	phURL    = "<url>"
	phPath   = "/<path>"
	phQuery  = "?<query>"
)

var (
	// urlPattern: a scheme, "://" and everything up to white space, a quote
	// or an angle bracket (Xray quotes URLs: Post "https://…/dns-query").
	urlPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>]+`)
	// v6Bracketed: [addr] or [addr%zone], with or without a port after.
	v6Bracketed = regexp.MustCompile(`\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[\w.\-]+)?\]`)
	// v6Bare: two colons at least among hex digits (an embedded IPv4 and a
	// zone allowed); validated before it is replaced (v6Candidate), so a
	// clock time "12:34:56" stays.
	v6Bare = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%[\w.\-]+)?`)
	// v4Pattern: any dotted quad, valid or not, glued to a word or not; a
	// four-part version string goes with it, which is a price worth paying.
	v4Pattern = regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`)
	// domainPattern: labels of letters (any script), digits, '-' or '_',
	// joined by dots, ending in a label of two or more letters or a punycode
	// label (xn--…), with an optional root dot. A single label (no dot) is
	// never a match; a label ending in a digit can only be inside.
	domainPattern = regexp.MustCompile(`(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_\-]{0,62})?\.)+(?:[xX][nN]--[A-Za-z0-9\-]{1,59}|\p{L}{2,63})\.?`)
)

// fileExtensions are last labels that are file names, not domains: none of
// them is a top-level domain (".so", ".sh", ".py"… are, and are not here).
var fileExtensions = map[string]bool{
	"go": true, "dat": true, "json": true, "txt": true, "log": true, "pprof": true,
	"proto": true, "mmdb": true, "yaml": true, "yml": true, "toml": true, "pem": true,
	"crt": true, "conf": true, "plist": true, "dylib": true,
}

// goPackages qualify a Go type or value in an error ("*net.OpError",
// "io.EOF", "tls.Conn"): a two-label match whose first label is one of these
// and whose second starts with an upper-case letter is Go, not a host.
var goPackages = map[string]bool{
	"io": true, "net": true, "os": true, "tls": true, "x509": true, "syscall": true,
	"context": true, "http": true, "url": true, "errors": true, "json": true,
	"netip": true, "fs": true, "bufio": true, "time": true, "http2": true, "quic": true,
}

// ScrubLine replaces every URL, IP address and domain name in s.
func ScrubLine(s string) string {
	if !strings.ContainsAny(s, ".:") {
		return s // nothing that could be a host
	}
	s = urlPattern.ReplaceAllStringFunc(s, scrubURL)
	s = v6Bracketed.ReplaceAllString(s, phIP)
	s = v6Bare.ReplaceAllStringFunc(s, func(m string) string {
		if i, j, ok := v6Candidate(m); ok {
			return m[:i] + phIP + m[j:]
		}
		return m
	})
	s = v4Pattern.ReplaceAllString(s, phIP)
	s = domainPattern.ReplaceAllStringFunc(s, scrubDomain)
	return s
}

// v6Candidate finds an IPv6 address in m and returns where it is: m whole,
// without a trailing ":port", or after dropping leading groups (a word glued
// in front: "tcp:2001:db8::1" keeps "tcp:").
func v6Candidate(m string) (int, int, bool) {
	end := len(strings.TrimRight(m, ".:"))
	try := func(s string) bool {
		a, err := netip.ParseAddr(s)
		return err == nil && a.Is6()
	}
	// Every start, not only after a colon: a word glued in front shares
	// hex letters with the first group ("pipefe80::1"). Candidates are
	// short, so the quadratic walk costs nothing.
	for start := 0; start < end && strings.Count(m[start:end], ":") >= 2; start++ {
		if try(m[start:end]) {
			return start, end, true
		}
		if i := strings.LastIndexByte(m[start:end], ':'); i > 0 && try(m[start:start+i]) {
			return start, start + i, true
		}
	}
	return 0, 0, false
}

func scrubDomain(m string) string {
	host := strings.TrimSuffix(m, ".")
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if fileExtensions[strings.ToLower(last)] {
		return m
	}
	if len(labels) == 2 && goPackages[labels[0]] && last != "" && last[0] >= 'A' && last[0] <= 'Z' {
		return m
	}
	return phDomain
}

// scrubURL keeps the scheme, the class of the host, the port and a path that
// is one of a few fixed ones; any other path, a query, a fragment and user
// information are replaced or dropped.
func scrubURL(m string) string {
	trimmed := strings.TrimRight(m, ".,:;)]}")
	tail := m[len(trimmed):]
	return scrubURLOnly(trimmed) + tail
}

func scrubURLOnly(m string) string {
	u, err := url.Parse(m)
	if err != nil || u.Scheme == "" {
		return phURL
	}
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	if h := u.Hostname(); h != "" {
		if _, err := netip.ParseAddr(h); err == nil {
			b.WriteString(phIP)
		} else {
			b.WriteString(phDomain)
		}
		if p := u.Port(); p != "" {
			b.WriteString(":" + p)
		}
	}
	switch u.Path {
	case "", "/", "/dns-query", "/resolve":
		b.WriteString(u.Path)
	default:
		b.WriteString(phPath)
	}
	if u.RawQuery != "" || u.ForceQuery {
		b.WriteString(phQuery)
	}
	return b.String()
}

// ── identical lines ──────────────────────────────────────────────────────────

// xrayRepeatEvery is the least time between two identical (scrubbed) lines
// of Xray's: after scrubbing, a burst of DNS errors at a network change (four
// in 3 ms, one per site) is the same line four times.
const xrayRepeatEvery = time.Second

// RepeatLimiter lets a line through once per every and counts the identical
// ones it drops, to be reported with the next one let through. It follows at
// most repeatKeys lines; past that it forgets the ones out of their window.
type RepeatLimiter struct {
	mu    sync.Mutex
	every time.Duration
	now   func() time.Time
	seen  map[string]*repeatEntry
}

type repeatEntry struct {
	last       time.Time
	suppressed int
}

const repeatKeys = 128

// XrayRepeats is the limiter of Xray's own lines (xrayLogHandler).
var XrayRepeats = &RepeatLimiter{every: xrayRepeatEvery, now: time.Now}

// Pass returns the line to write, with the count of identical lines dropped
// before it, or "" when this one is dropped.
func (l *RepeatLimiter) Pass(line string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.seen == nil {
		l.seen = map[string]*repeatEntry{}
	}
	e := l.seen[line]
	if e != nil && now.Sub(e.last) < l.every && now.Sub(e.last) >= 0 {
		e.suppressed++
		return ""
	}
	n := 0
	if e != nil {
		n = e.suppressed
	}
	if len(l.seen) >= repeatKeys && e == nil {
		for k, v := range l.seen {
			if now.Sub(v.last) >= l.every || now.Sub(v.last) < 0 {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= repeatKeys {
			clear(l.seen)
		}
	}
	l.seen[line] = &repeatEntry{last: now}
	if n > 0 {
		return fmt.Sprintf("%s (+%d identical suppressed)", line, n)
	}
	return line
}
