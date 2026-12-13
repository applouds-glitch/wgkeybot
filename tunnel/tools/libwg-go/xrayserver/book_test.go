// wgkeybot (not upstream).

package xrayserver

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func fixed(a []netip.Addr, err error, calls *atomic.Int32) Lookup {
	return func(context.Context, string) ([]netip.Addr, error) {
		if calls != nil {
			calls.Add(1)
		}
		return a, err
	}
}

func TestHosts(t *testing.T) {
	cfg := `{
	  "outbounds": [
	    {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "Srv.Example.com.", "port": 443}]}},
	    {"protocol": "trojan", "settings": {"servers": [{"address": "t.example.net"}, {"address": "1.2.3.4"}]}},
	    {"Protocol": "vless", "Settings": {"Address": "flat.example.org"}},
	    {"protocol": "vless", "settings": {"vnext": [{"address": "srv.example.com"}]}},
	    {"protocol": "socks", "settings": {"servers": [{"address": "[2001:db8::1]"}]}},
	    {"protocol": "freedom", "settings": {"redirect": "x"}},
	    {"protocol": "dns", "settings": {"address": "8.8.8.8"}}
	  ]
	}`
	got := Hosts([]byte(cfg))
	want := []string{"srv.example.com", "t.example.net", "flat.example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Hosts = %v, want %v", got, want)
	}
	if Hosts([]byte("not json")) != nil {
		t.Fatal("a broken config has no hosts")
	}
}

func TestResolveDoHFirst(t *testing.T) {
	var dohCalls, sysCalls atomic.Int32
	b := New(fixed(addrs("2001:db8::7", "203.0.113.1"), nil, &dohCalls),
		fixed(addrs("198.51.100.9"), nil, &sysCalls), func() string { return "n1" })
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	if !b.Has("SRV.example.com.") {
		t.Fatal("Has must match without case and trailing dot")
	}
	got, src, fresh, err := b.Resolve(context.Background(), "srv.example.com")
	if err != nil || src != SourceDoH || !fresh {
		t.Fatalf("Resolve = %v %v %v %v", got, src, fresh, err)
	}
	// IPv4 first: no IPv6 route is the common case.
	if !reflect.DeepEqual(got, addrs("203.0.113.1", "2001:db8::7")) {
		t.Fatalf("order = %v", got)
	}
	if _, _, fresh, _ := b.Resolve(context.Background(), "srv.example.com"); fresh {
		t.Fatal("the second call must come from the book")
	}
	if dohCalls.Load() != 1 || sysCalls.Load() != 0 {
		t.Fatalf("doh=%d system=%d", dohCalls.Load(), sysCalls.Load())
	}
}

// A poisoned or empty DoH answer is not an answer: the network's DNS steps in,
// for a short while only.
func TestResolveFallsBackToSystem(t *testing.T) {
	now := time.Unix(1000, 0)
	var dohCalls atomic.Int32
	b := New(fixed(addrs("127.0.0.1", "10.0.0.1"), nil, &dohCalls),
		fixed(addrs("198.51.100.9"), nil, nil), func() string { return "n1" })
	b.now = func() time.Time { return now }
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	got, src, _, err := b.Resolve(context.Background(), "srv.example.com")
	if err != nil || src != SourceSystem || !reflect.DeepEqual(got, addrs("198.51.100.9")) {
		t.Fatalf("Resolve = %v %v %v", got, src, err)
	}
	now = now.Add(SystemTTL + time.Second)
	if _, _, fresh, _ := b.Resolve(context.Background(), "srv.example.com"); !fresh || dohCalls.Load() != 2 {
		t.Fatalf("after SystemTTL DoH must be asked again: fresh=%v doh=%d", fresh, dohCalls.Load())
	}

	b2 := New(fixed(nil, errors.New("down"), nil), fixed(nil, errors.New("down"), nil), func() string { return "n1" })
	b2.Reset([]string{"srv.example.com"}, ModeDoH)
	if _, _, _, err := b2.Resolve(context.Background(), "srv.example.com"); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("err = %v", err)
	}
}

func TestModeSystemSkipsDoH(t *testing.T) {
	var dohCalls atomic.Int32
	b := New(fixed(addrs("203.0.113.1"), nil, &dohCalls), fixed(addrs("198.51.100.9"), nil, nil), func() string { return "n1" })
	b.Reset([]string{"srv.example.com"}, ParseMode(" System "))
	if _, src, _, _ := b.Resolve(context.Background(), "srv.example.com"); src != SourceSystem || dohCalls.Load() != 0 {
		t.Fatalf("src=%v doh=%d", src, dohCalls.Load())
	}
	if ParseMode("") != ModeDoH || ParseMode("doh") != ModeDoH {
		t.Fatal("anything but system is DoH")
	}
}

func TestEpochForgets(t *testing.T) {
	epoch := "wifi"
	var calls atomic.Int32
	b := New(fixed(addrs("203.0.113.1", "203.0.113.2"), nil, &calls), nil, func() string { return epoch })
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	b.Resolve(context.Background(), "srv.example.com")
	b.Good("srv.example.com", netip.MustParseAddr("203.0.113.2"))
	epoch = "lte"
	got, _, fresh, _ := b.Resolve(context.Background(), "srv.example.com")
	if !fresh || calls.Load() != 2 || got[0] != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("a network event must forget the answer and its order: %v fresh=%v calls=%d", got, fresh, calls.Load())
	}
}

func TestGoodAndBadReorder(t *testing.T) {
	b := New(fixed(addrs("203.0.113.1", "203.0.113.2", "203.0.113.3"), nil, nil), nil, func() string { return "n1" })
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	ctx := context.Background()
	b.Resolve(ctx, "srv.example.com")
	b.Bad("srv.example.com", netip.MustParseAddr("203.0.113.1"))
	got, _, _, _ := b.Resolve(ctx, "srv.example.com")
	if !reflect.DeepEqual(got, addrs("203.0.113.2", "203.0.113.3", "203.0.113.1")) {
		t.Fatalf("after Bad: %v", got)
	}
	b.Good("srv.example.com", netip.MustParseAddr("203.0.113.3"))
	got, _, _, _ = b.Resolve(ctx, "srv.example.com")
	if !reflect.DeepEqual(got, addrs("203.0.113.3", "203.0.113.2", "203.0.113.1")) {
		t.Fatalf("after Good: %v", got)
	}
	// The caller's slice is its own.
	got[0] = netip.MustParseAddr("192.0.2.1")
	again, _, _, _ := b.Resolve(ctx, "srv.example.com")
	if again[0] != netip.MustParseAddr("203.0.113.3") {
		t.Fatal("a caller changed the book")
	}
}

func TestConcurrentCallersShareOneLookup(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	doh := func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		<-release
		return addrs("203.0.113.1"), nil
	}
	b := New(doh, nil, func() string { return "n1" })
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, _, _, err := b.Resolve(context.Background(), "srv.example.com"); err != nil || len(got) != 1 {
				t.Errorf("Resolve = %v %v", got, err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", calls.Load())
	}
}

// An answer that lands after Reset belongs to the config that is gone.
func TestResetDropsLateAnswer(t *testing.T) {
	release := make(chan struct{})
	doh := func(context.Context, string) ([]netip.Addr, error) {
		<-release
		return addrs("203.0.113.1"), nil
	}
	b := New(doh, nil, func() string { return "n1" })
	b.Reset([]string{"srv.example.com"}, ModeDoH)
	done := make(chan struct{})
	go func() { b.Resolve(context.Background(), "srv.example.com"); close(done) }()
	time.Sleep(20 * time.Millisecond)
	b.Reset(nil, ModeDoH)
	close(release)
	<-done
	b.mu.Lock()
	n := len(b.entries)
	b.mu.Unlock()
	if n != 0 {
		t.Fatal("a late answer was kept after Reset")
	}
}
