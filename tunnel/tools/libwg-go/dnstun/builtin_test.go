package dnstun

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// The messages name indexes and counts, never values: the point of the
// masking is that they do not show.

func TestBuiltinDecodes(t *testing.T) {
	b, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Domains) == 0 || b.Domains[0] == "" {
		t.Error("no domain")
	}
	if len(b.EncryptionKey) != 32 {
		t.Errorf("key of %d characters, want 32 (the server's encrypt_key.txt)", len(b.EncryptionKey))
	}
	if b.EncMethod < 0 || b.EncMethod > 5 {
		t.Errorf("method %d", b.EncMethod)
	}
	// Every resolver that passed all three runs on the Pixel over a hotspot on
	// 2026-12-03, fastest first: the ten the app started with, then 23 more
	// (2026-12-05).
	if len(b.Resolvers) != 33 {
		t.Errorf("%d resolvers, want the 33 that passed every run", len(b.Resolvers))
	}
	for i, r := range b.Resolvers {
		if _, err := netip.ParseAddr(r); err != nil {
			t.Errorf("resolver %d is not an IP", i)
		}
	}
	if gate, err := BuiltinGate(); err != nil {
		t.Errorf("gate: %v", err)
	} else if ap, err := netip.ParseAddrPort(gate); err != nil || !ap.Addr().IsGlobalUnicast() || ap.Addr().IsPrivate() {
		t.Error("the gate is not a public IP:port")
	}
	// Our API's mirror (2026-12-05): a bare host name, no scheme or path.
	if m, err := BuiltinMirror(); err != nil {
		t.Errorf("mirror: %v", err)
	} else if !strings.Contains(m, ".") || strings.ContainsAny(m, ":/") {
		t.Error("the mirror is not a host name")
	}
	if _, err := clientConfig(b, 18130); err != nil {
		t.Errorf("the built-in tunnel is no usable config: %v", err)
	}
}

// Nothing of the built-in tunnel appears in the source as written.
func TestBuiltinDoesNotShowInTheSource(t *testing.T) {
	b, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var src []byte
	for _, f := range []string{"builtin.go", "builtin_data.go", "builtin_gen.go"} {
		p, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, p...)
	}
	values := append(append([]string{b.EncryptionKey}, b.Domains...), b.Resolvers...)
	gate, _ := BuiltinGate()
	if ap, err := netip.ParseAddrPort(gate); err == nil {
		values = append(values, ap.Addr().String())
	}
	if m, err := BuiltinMirror(); err == nil {
		values = append(values, m)
	}
	for i, v := range values {
		if bytes.Contains(src, []byte(v)) {
			t.Errorf("value %d is in the source as plain text", i)
		}
	}
}

func TestMaskBuiltinRoundTrips(t *testing.T) {
	seed, data := []byte("seed"), []byte(strings.Repeat("0123456789", 10)) // spans 4 blocks
	masked := MaskBuiltin(seed, data)
	if bytes.Equal(masked, data) || bytes.Contains(masked, []byte("0123456789")) {
		t.Fatal("masking left the data readable")
	}
	if !bytes.Equal(MaskBuiltin(seed, masked), data) {
		t.Fatal("unmasking did not give the data back")
	}
	if bytes.Equal(MaskBuiltin([]byte("other"), data), masked) {
		t.Error("the seed changes nothing")
	}
}

func TestWithBuiltinPutsTheNetworkFirst(t *testing.T) {
	b, _ := Builtin()
	network := []string{"192.0.2.53", " " + b.Resolvers[0] + ":53 ", ""}
	c, err := WithBuiltin(Config{Resolvers: network})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Domains) == 0 || c.EncryptionKey != b.EncryptionKey || c.EncMethod != b.EncMethod {
		t.Error("the built-in server was not taken")
	}
	// The network's two resolvers first, then the built-in ones but the one
	// the network already named.
	if len(c.Resolvers) != 1+len(b.Resolvers) {
		t.Fatalf("%d resolvers, want %d", len(c.Resolvers), 1+len(b.Resolvers))
	}
	if c.Resolvers[0] != "192.0.2.53" || resolverIdentity(c.Resolvers[1]) != resolverIdentity(b.Resolvers[0]) {
		t.Error("the network's resolvers are not first")
	}
}

func TestWithBuiltinKeepsAServerOfItsOwn(t *testing.T) {
	own := Config{Domains: []string{"t.example.org"}, EncryptionKey: "own", EncMethod: 1}
	c, err := WithBuiltin(own)
	if err != nil {
		t.Fatal(err)
	}
	if c.Domains[0] != "t.example.org" || c.EncryptionKey != "own" || c.EncMethod != 1 {
		t.Error("a config's own server was replaced")
	}
	if len(c.Resolvers) == 0 {
		t.Error("no built-in resolvers added")
	}
}

func TestRedactBuiltinHidesTheValuesInALogLine(t *testing.T) {
	b, _ := Builtin()
	line := "Session init attempt with " + strings.ToUpper(b.Domains[0]) + " and resolver " + b.Resolvers[2] +
		"; query x." + b.Domains[0] + " to " + b.Resolvers[0] + ":53; other 1" + b.Resolvers[1] + " 192.0.2.53"
	got := RedactBuiltin(line)
	for i, v := range append(append([]string(nil), b.Domains...), b.Resolvers[0], b.Resolvers[2]) {
		if strings.Contains(strings.ToLower(got), strings.ToLower(v)) {
			t.Errorf("value %d is still in the line", i)
		}
	}
	for _, want := range []string{"with <tunnel> and resolver builtin#3", "x.<tunnel> to builtin#1:53", " 192.0.2.53"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in the line", want)
		}
	}
	gate, _ := BuiltinGate()
	gateIP := netip.MustParseAddrPort(gate).Addr().String()
	if got := RedactBuiltin("New SOCKS5 TCP CONNECT to " + gate + ", Stream ID: 1"); strings.Contains(got, gateIP) ||
		!strings.Contains(got, "<gate>:") {
		t.Error("the gate's address is still in the line")
	}
	mirror, _ := BuiltinMirror()
	if got := RedactBuiltin("dial tcp: lookup " + strings.ToUpper(mirror) + ": no such host"); strings.Contains(strings.ToLower(got), strings.ToLower(mirror)) ||
		!strings.Contains(got, "lookup <mirror>:") {
		t.Error("the mirror is still in the line")
	}
	// A longer address that merely contains a built-in one is another host.
	if !strings.Contains(got, "other 1"+b.Resolvers[1]) {
		t.Error("an address containing a built-in one was redacted")
	}
}

// Every line the library logs goes through RedactMirror: it renames the
// mirror and nothing of the tunnel's, whose resolvers may be any network's own.
func TestRedactMirrorRenamesOnlyTheMirror(t *testing.T) {
	b, _ := Builtin()
	mirror, _ := BuiltinMirror()
	line := "[DNS] Trying server 0 (0, " + b.Resolvers[0] + ") for " + strings.ToUpper(mirror) + "; " + b.Domains[0]
	got := RedactMirror(line)
	if strings.Contains(strings.ToLower(got), strings.ToLower(mirror)) || !strings.Contains(got, " for <mirror>;") {
		t.Error("the mirror is still in the line")
	}
	if !strings.Contains(got, b.Resolvers[0]) || !strings.Contains(got, b.Domains[0]) {
		t.Error("RedactMirror renamed more than the mirror")
	}
	if RedactMirror("nothing here") != "nothing here" {
		t.Error("a line without the mirror changed")
	}
}

func TestValidMirrorHost(t *testing.T) {
	for _, h := range []string{"a.example", "api-2.cdn.example.org", "X1.EXAMPLE"} {
		if !ValidMirrorHost(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"", "example", "https://a.example", "a.example:443", "a.example/x", "-a.example", "a..example", "a.example."} {
		if ValidMirrorHost(h) {
			t.Errorf("%q taken", h)
		}
	}
}
