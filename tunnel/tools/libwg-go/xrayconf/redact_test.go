// wgkeybot (not upstream).

package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactor(t *testing.T) {
	cfg := `{
	  "inbounds": [{"protocol":"tun","settings":{"password":"inbound-only-pass"}}],
	  "outbounds": [
	    {"protocol":"vless","settings":{"vnext":[{"address":"nl1.example.net","users":[{"id":"` + testUUID + `"}]}]},
	     "streamSettings":{"realitySettings":{"publicKey":"` + testPublicKey + `","shortId":"` + testShortID + `","serverName":"www.example.com"}}},
	    {"protocol":"trojan","settings":{"servers":[{"password":"trojan-secret-1"}]}},
	    {"protocol":"wireguard","settings":{"secretKey":"wg-private-key-base64=","peers":[{"publicKey":"wg-peer-public=","preSharedKey":"wg-psk-value="}]}},
	    {"protocol":"hysteria","settings":{"auth":"hy-auth-token"}},
	    {"protocol":"vless","settings":{"vnext":[{"users":[{"id":"short","encryption":"none"}]}]}},
	    {"protocol":"freedom","streamSettings":{"kcpSettings":{"seed":"kcp-seed-value"}}}
	  ]}`
	r := NewRedactor([]byte(cfg))
	line := "dial " + testUUID + " pk=" + testPublicKey + " sid=" + testShortID +
		" trojan-secret-1 wg-private-key-base64= wg-peer-public= wg-psk-value= hy-auth-token kcp-seed-value" +
		" to www.example.com encryption=none id=short other=AABBCCDD-0000-1111-2222-333344445555"
	got := r.Redact(line)
	for _, secret := range []string{testUUID, testPublicKey, testShortID, "trojan-secret-1", "wg-private-key-base64=",
		"wg-peer-public=", "wg-psk-value=", "hy-auth-token", "kcp-seed-value", "AABBCCDD-0000-1111-2222-333344445555"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q not redacted: %s", secret, got)
		}
	}
	// Not secrets, or too short to replace without garbling the line.
	for _, kept := range []string{"www.example.com", "encryption=none", "id=short", "dial "} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q was redacted: %s", kept, got)
		}
	}
	// Only outbounds are read: an inbound's password is gone from the
	// rewritten config anyway.
	if !strings.Contains(r.Redact("inbound-only-pass"), "inbound-only-pass") {
		t.Error("inbound values collected")
	}
	if r.Count() != 9 {
		t.Errorf("Count = %d, want 9", r.Count())
	}
}

func TestRedactorWithoutConfig(t *testing.T) {
	var nilR *Redactor
	for _, r := range []*Redactor{nilR, NewRedactor([]byte("not json")), NewRedactor(nil)} {
		if got := r.Redact("x " + testUUID + " y"); got != "x "+Redacted+" y" {
			t.Errorf("Redact = %q", got)
		}
		if r.Count() != 0 {
			t.Error("secrets from nothing")
		}
	}
}

// A secret that contains another goes whole, not as a half-replaced remnant.
func TestRedactorLongestFirst(t *testing.T) {
	r := NewRedactor([]byte(`{"outbounds":[{"settings":{"password":"abcdef","auth":"abcdefghijkl"}}]}`))
	if got := r.Redact("abcdefghijkl"); got != Redacted {
		t.Errorf("Redact = %q", got)
	}
}

func TestJavaUTF8(t *testing.T) {
	cases := map[string]string{
		"plain ascii":                          "plain ascii",
		"Привет 🇳🇱":                            "Привет 🇳🇱",
		"\xed\xa0\xbc\xed\xb7\xb3 x":           "🇳 x", // U+1F1F3 as two surrogates
		"a\xc0\x80b":                           "a\x00b",
		"lone \xed\xa0\xbc end":                "lone � end",
		"퟿ stays":                              "퟿ stays", // ED 9F BF: not a surrogate
		"\xed\xa0\xbd\xed\xb8\x80\xed\xa0\xbd": "😀�",
	}
	for in, want := range cases {
		if got := JavaUTF8(in); got != want {
			t.Errorf("JavaUTF8(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestASCIIJSON(t *testing.T) {
	in := []byte(`{"r":"🇳🇱 Привет","a":"plain"}`)
	out := ASCIIJSON(in)
	for _, c := range out {
		if c >= 0x80 {
			t.Fatalf("non-ASCII byte left: %s", out)
		}
	}
	// The flag's first half as a surrogate escape, the Cyrillic П as a BMP one
	// (spelled with \x5c: a literal backslash-u in this file is too easily
	// turned into the character by an editor).
	for _, esc := range []string{"\x5cud83c\x5cuddf3", "\x5cu041f"} {
		if !strings.Contains(string(out), esc) {
			t.Errorf("%s lacks %s", out, esc)
		}
	}
	var a, b map[string]string
	if err := json.Unmarshal(in, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &b); err != nil {
		t.Fatalf("escaped text is not JSON: %v", err)
	}
	if a["r"] != b["r"] || a["a"] != b["a"] {
		t.Errorf("round trip: %q -> %q", a, b)
	}
	if !utf8.Valid(out) {
		t.Error("not valid UTF-8")
	}
}
