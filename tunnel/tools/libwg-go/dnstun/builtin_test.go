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
	if len(b.Resolvers) != 10 {
		t.Errorf("%d resolvers, want the 10 best", len(b.Resolvers))
	}
	for i, r := range b.Resolvers {
		if _, err := netip.ParseAddr(r); err != nil {
			t.Errorf("resolver %d is not an IP", i)
		}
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
	// A longer address that merely contains a built-in one is another host.
	if !strings.Contains(got, "other 1"+b.Resolvers[1]) {
		t.Error("an address containing a built-in one was redacted")
	}
}
