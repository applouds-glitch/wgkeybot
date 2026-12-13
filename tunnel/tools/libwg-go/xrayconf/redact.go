// wgkeybot (not upstream).

package xrayconf

import (
	"regexp"
	"sort"
	"strings"
)

// Redacted is what a secret is replaced with.
const Redacted = "<redacted>"

// secretKeys are the fields whose string values a config's outbounds keep
// secret, wherever they occur under an outbound's settings or streamSettings:
// the VLESS/VMess id, Trojan/Shadowsocks/Hysteria passwords and auth,
// REALITY's keys and shortId, WireGuard's keys, mKCP's seed, a SOCKS/HTTP
// upstream's pass. Xray's errors quote config values (a StringList that does
// not parse is printed whole; a bad UUID is named in the message), and a
// journal the user exports must not hand any of them out.
var secretKeys = map[string]bool{
	"id":           true,
	"password":     true,
	"pass":         true,
	"privatekey":   true,
	"publickey":    true,
	"secretkey":    true,
	"shortid":      true,
	"presharedkey": true,
	"auth":         true,
	"seed":         true,
	// VLESS post-quantum encryption: "mlkem768x25519plus.….<key>". "none" is
	// filtered out by the length floor below.
	"encryption": true,
}

// minSecretLen keeps short values out of the replacement: a two-character
// shortId replaced everywhere would garble ordinary words in every line, and
// a value that short identifies nobody.
const minSecretLen = 6

// uuidPattern masks anything UUID-shaped, the config's or not: an id Xray
// prints after normalising it (case, or a 1-30 byte string mapped to a UUID)
// would no longer match the config's literal.
var uuidPattern = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// Redactor replaces a config's secrets in text. The zero value (and nil)
// masks UUIDs only.
type Redactor struct {
	secrets []string // longest first, so a secret containing another goes whole
}

// NewRedactor collects the secrets of config's outbounds. A config that does
// not parse gives a Redactor that masks UUIDs only, which is all one can do
// with it; Start refuses such a config anyway.
func NewRedactor(config []byte) *Redactor {
	r := &Redactor{}
	v, err := decode(config)
	if err != nil {
		return r
	}
	m, ok := v.(map[string]any)
	if !ok {
		return r
	}
	outs, _ := objectList(m, "outbounds", "outbound")
	set := map[string]bool{}
	for _, o := range outs {
		for _, key := range []string{"settings", "streamSettings"} {
			if s, ok := getFold(o, key); ok {
				collectSecrets(s, set)
			}
		}
	}
	for s := range set {
		r.secrets = append(r.secrets, s)
	}
	sort.Slice(r.secrets, func(i, j int) bool {
		if len(r.secrets[i]) != len(r.secrets[j]) {
			return len(r.secrets[i]) > len(r.secrets[j])
		}
		return r.secrets[i] < r.secrets[j]
	})
	return r
}

func collectSecrets(v any, set map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if secretKeys[strings.ToLower(k)] {
				addSecret(e, set)
			}
			collectSecrets(e, set)
		}
	case []any:
		for _, e := range t {
			collectSecrets(e, set)
		}
	}
}

// addSecret takes a string value, or every string of an array of them
// (REALITY's shortIds on a server side, say).
func addSecret(v any, set map[string]bool) {
	switch t := v.(type) {
	case string:
		if len(t) >= minSecretLen {
			set[t] = true
		}
	case []any:
		for _, e := range t {
			addSecret(e, set)
		}
	}
}

// Redact returns s with every secret and every UUID-shaped string replaced.
func (r *Redactor) Redact(s string) string {
	if r != nil {
		for _, sec := range r.secrets {
			if strings.Contains(s, sec) {
				s = strings.ReplaceAll(s, sec, Redacted)
			}
		}
	}
	return uuidPattern.ReplaceAllString(s, Redacted)
}

// Count is the number of secrets collected (for the tests and the start log).
func (r *Redactor) Count() int {
	if r == nil {
		return 0
	}
	return len(r.secrets)
}
