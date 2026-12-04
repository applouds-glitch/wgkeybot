package dnstun

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// fetch makes one request on a new connection with cache and tells whether
// its handshake resumed; reading the response also takes in the server's
// ticket (TLS 1.3 sends it after the handshake).
func fetch(t *testing.T, srv *httptest.Server, cache tls.ClientSessionCache) bool {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:            roots,
			CurvePreferences:   tunnelTLSCurves,
			ClientSessionCache: cache,
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.TLS.DidResume
}

func tlsServer(t *testing.T) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func savedTickets(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f ticketFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return len(f.Tickets)
}

// The point of the file: a new process (a new cache on the same file)
// resumes the session the last one left.
func TestTicketSurvivesARestart(t *testing.T) {
	srv := tlsServer(t)
	path := filepath.Join(t.TempDir(), "dnstun_tls.json")

	if fetch(t, srv, &ticketCache{path: path}) {
		t.Fatal("first handshake resumed with an empty cache")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("no ticket file: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("ticket file mode %v, want 0600: it holds the resumption secret", st.Mode().Perm())
	}
	if n := savedTickets(t, path); n != 1 {
		t.Fatalf("%d tickets saved, want 1", n)
	}

	if !fetch(t, srv, &ticketCache{path: path}) {
		t.Fatal("a new cache on the same file did not resume")
	}
}

func TestTicketCacheInMemoryOnly(t *testing.T) {
	srv := tlsServer(t)
	c := &ticketCache{}
	fetch(t, srv, c)
	if !fetch(t, srv, c) {
		t.Error("the same memory cache did not resume")
	}
	if fetch(t, srv, &ticketCache{}) {
		t.Error("a new memory cache resumed: nothing should carry over")
	}
}

// crypto/tls drops the ticket after any failed handshake that offered it; a
// tunnel stall is no reason to lose it, so one failure keeps it and the
// second in a row drops it.
func TestTicketOutlivesOneFailure(t *testing.T) {
	srv := tlsServer(t)
	path := filepath.Join(t.TempDir(), "dnstun_tls.json")
	c := &ticketCache{path: path}
	fetch(t, srv, c)
	key := c.entries[0].key

	c.Put(key, nil)
	if _, ok := c.Get(key); !ok {
		t.Fatal("one failure dropped the ticket")
	}
	if !fetch(t, srv, &ticketCache{path: path}) {
		t.Fatal("the file lost the ticket after one failure")
	}

	// fetch above was another cache; in c the strike still stands, and a
	// fresh ticket would clear it. A second failure drops it.
	c.Put(key, nil)
	if _, ok := c.Get(key); ok {
		t.Fatal("two failures in a row kept the ticket")
	}
	if n := savedTickets(t, path); n != 0 {
		t.Errorf("%d tickets left in the file, want 0", n)
	}
}

func TestTicketStrikesResetOnANewTicket(t *testing.T) {
	srv := tlsServer(t)
	c := &ticketCache{}
	fetch(t, srv, c)
	key := c.entries[0].key
	c.Put(key, nil)
	fetch(t, srv, c) // resumes, and the server's new ticket replaces the old
	c.Put(key, nil)
	if _, ok := c.Get(key); !ok {
		t.Error("a strike from before the new ticket counted against it")
	}
}

func TestTicketCacheIgnoresABadFile(t *testing.T) {
	srv := tlsServer(t)
	path := filepath.Join(t.TempDir(), "dnstun_tls.json")
	for _, junk := range []string{"not json", `{"v":2,"tickets":[]}`, `{"v":1,"tickets":[{"key":"x","ticket":"AAAA","state":"AAAA"}]}`} {
		if err := os.WriteFile(path, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if fetch(t, srv, &ticketCache{path: path}) {
			t.Fatalf("%q: resumed from a bad file", junk)
		}
		if n := savedTickets(t, path); n != 1 {
			t.Fatalf("%q: the bad file was not replaced (%d tickets)", junk, n)
		}
	}
}

func TestTicketCacheKeepsTheNewest(t *testing.T) {
	srv := tlsServer(t)
	path := filepath.Join(t.TempDir(), "dnstun_tls.json")
	c := &ticketCache{path: path}
	fetch(t, srv, c)
	cs := c.entries[0].cs
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		c.Put(k, cs)
	}
	if len(c.entries) != maxTickets || c.entries[0].key != "b" {
		t.Fatalf("entries %d, oldest %q; want %d, oldest b", len(c.entries), c.entries[0].key, maxTickets)
	}
	if n := savedTickets(t, path); n != maxTickets {
		t.Errorf("%d tickets saved, want %d", n, maxTickets)
	}
}

func TestTicketCacheForSharesByPath(t *testing.T) {
	a, b := ticketCacheFor("/x/one"), ticketCacheFor("/x/one")
	if a != b {
		t.Error("two caches for one file: a session would not see the other's ticket")
	}
	if ticketCacheFor("/x/two") == a {
		t.Error("two files share a cache")
	}
}
