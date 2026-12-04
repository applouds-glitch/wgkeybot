package dnstun

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeTunnel struct {
	ready     chan struct{} // nil: ready at once
	transport string
	readyErr  error
	rt        http.RoundTripper
	clients   atomic.Int32
	stops     atomic.Int32
	done      chan struct{}
	once      sync.Once
}

func (f *fakeTunnel) WaitReady(ctx context.Context) error {
	if f.ready != nil {
		select {
		case <-f.ready:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.readyErr
}
func (f *fakeTunnel) HTTPClient(d time.Duration) *http.Client {
	f.clients.Add(1)
	return &http.Client{Transport: f.rt, Timeout: d}
}
func (f *fakeTunnel) Stop()                 { f.stops.Add(1); f.once.Do(func() { close(f.done) }) }
func (f *fakeTunnel) Done() <-chan struct{} { return f.done }
func (f *fakeTunnel) stopped() bool         { return f.stops.Load() > 0 }

func ok(body string) rtFunc {
	return func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
}

// sideConfig names one transport, so that a session is one tunnel; the
// UDP/TCP race has its own tests.
func sideConfig() Config {
	c := testConfig()
	c.Transport = TransportUDP
	return c
}

// eventually: Side stops a tunnel it gives up on without waiting for it.
func eventually(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// testSide counts the tunnels it raises; next decides how each one behaves.
func testSide(next func(n int) *fakeTunnel) (*Side, *[]*fakeTunnel) {
	var raised []*fakeTunnel
	s := NewSide()
	s.IdleGrace = time.Hour
	s.start = func(Config) (tunnel, error) {
		f := next(len(raised))
		f.done = make(chan struct{})
		raised = append(raised, f)
		return f, nil
	}
	return s, &raised
}

func TestSideReusesTheSessionWithinTheGrace(t *testing.T) {
	var auth, accept, version string
	s, raised := testSide(func(int) *fakeTunnel {
		return &fakeTunnel{rt: rtFunc(func(r *http.Request) (*http.Response, error) {
			auth, accept, version = r.Header.Get("Authorization"), r.Header.Get("Accept"), r.Header.Get("X-App-Version")
			return ok(`{"a":1}`)(r)
		})}
	})
	for i := 0; i < 2; i++ {
		resp, err := s.Get(context.Background(), sideConfig(), "https://api.example/x",
			map[string]string{"Authorization": "Bearer t", "X-App-Version": "2.9.0"})
		if err != nil || resp.Status != 200 || string(resp.Body) != `{"a":1}` {
			t.Fatalf("Get %d = %+v, %v", i, resp, err)
		}
	}
	if len(*raised) != 1 {
		t.Errorf("raised %d tunnels, want 1", len(*raised))
	}
	if n := (*raised)[0].clients.Load(); n != 1 {
		t.Errorf("%d HTTP clients for one session, want 1 (its TLS connection reused)", n)
	}
	if auth != "Bearer t" || accept != "application/json" || version != "2.9.0" {
		t.Errorf("headers Authorization=%q Accept=%q X-App-Version=%q", auth, accept, version)
	}
	s.Close()
	if !(*raised)[0].stopped() {
		t.Error("Close left the tunnel up")
	}
}

func TestSideLetsTheSessionGoAfterTheGrace(t *testing.T) {
	s, raised := testSide(func(int) *fakeTunnel { return &fakeTunnel{rt: ok("x")} })
	s.IdleGrace = 30 * time.Millisecond
	if _, err := s.Get(context.Background(), sideConfig(), "http://a/", nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if !(*raised)[0].stopped() {
		t.Fatal("tunnel still up after the grace")
	}
	if _, err := s.Get(context.Background(), sideConfig(), "http://a/", nil); err != nil {
		t.Fatal(err)
	}
	if len(*raised) != 2 {
		t.Errorf("raised %d tunnels, want a fresh one after the grace", len(*raised))
	}
}

// A request inside the grace re-arms it: the first request's timer, stopped
// or already firing, must not take down the session the second one uses.
func TestSideStaleGraceTimerStandsDown(t *testing.T) {
	s, raised := testSide(func(int) *fakeTunnel { return &fakeTunnel{rt: ok("x")} })
	s.IdleGrace = 60 * time.Millisecond
	s.Get(context.Background(), sideConfig(), "http://a/", nil)
	time.Sleep(45 * time.Millisecond)
	s.Get(context.Background(), sideConfig(), "http://a/", nil)
	time.Sleep(40 * time.Millisecond) // past the first timer, inside the second
	if (*raised)[0].stopped() {
		t.Fatal("the first request's timer took down the reused session")
	}
	time.Sleep(60 * time.Millisecond)
	if !(*raised)[0].stopped() {
		t.Fatal("the second request's timer did not end the session")
	}
}

func TestSideNewConfigNewSession(t *testing.T) {
	s, raised := testSide(func(int) *fakeTunnel { return &fakeTunnel{rt: ok("x")} })
	s.Get(context.Background(), sideConfig(), "http://a/", nil)
	c := sideConfig()
	c.Resolvers = []string{"10.0.0.1"} // the phone moved to another network
	s.Get(context.Background(), c, "http://a/", nil)
	if len(*raised) != 2 || !(*raised)[0].stopped() || (*raised)[1].stopped() {
		t.Fatalf("raised %d, first stopped %v, second stopped %v",
			len(*raised), (*raised)[0].stopped(), len(*raised) > 1 && (*raised)[1].stopped())
	}
	s.Close()
}

func TestSideNoSessionKeepsNothing(t *testing.T) {
	s, raised := testSide(func(n int) *fakeTunnel {
		if n == 0 {
			return &fakeTunnel{readyErr: errors.New("deadline")}
		}
		return &fakeTunnel{rt: ok("x")}
	})
	_, err := s.Get(context.Background(), sideConfig(), "http://a/", nil)
	if !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	eventually(t, (*raised)[0].stopped, "a tunnel without a session was left running")
	if _, err := s.Get(context.Background(), sideConfig(), "http://a/", nil); err != nil || len(*raised) != 2 {
		t.Fatalf("second Get: %v, raised %d", err, len(*raised))
	}
	s.Close()
}

func TestSideFailedRequestDropsTheSession(t *testing.T) {
	s, raised := testSide(func(n int) *fakeTunnel {
		if n == 0 {
			return &fakeTunnel{rt: rtFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("stream reset")
			})}
		}
		return &fakeTunnel{rt: ok("x")}
	})
	if _, err := s.Get(context.Background(), sideConfig(), "http://a/", nil); err == nil {
		t.Fatal("a failed request reported success")
	}
	if !(*raised)[0].stopped() {
		t.Error("the session of a failed request was kept")
	}
	if _, err := s.Get(context.Background(), sideConfig(), "http://a/", nil); err != nil || len(*raised) != 2 {
		t.Fatalf("second Get: %v, raised %d", err, len(*raised))
	}
	s.Close()
}

func TestSideCapsTheBody(t *testing.T) {
	s, _ := testSide(func(int) *fakeTunnel { return &fakeTunnel{rt: ok(strings.Repeat("z", 100))} })
	s.BodyLimit = 10
	resp, err := s.Get(context.Background(), sideConfig(), "http://a/", nil)
	if err != nil || len(resp.Body) != 10 {
		t.Fatalf("body %d bytes, %v; want 10", len(resp.Body), err)
	}
	s.Close()
}

func TestConfigKeyHidesTheKey(t *testing.T) {
	c := testConfig()
	k := configKey(c)
	if strings.Contains(k, c.EncryptionKey) || len(k) != 16 {
		t.Errorf("key %q", k)
	}
	c.EncryptionKey = "another"
	if configKey(c) == k {
		t.Error("a different key gave the same config key")
	}
}

// raceSide raises a tunnel per transport the race asks for; next decides how
// each behaves by its transport.
func raceSide(next func(transport string) *fakeTunnel) (*Side, func() map[string]*fakeTunnel) {
	var mu sync.Mutex
	raised := map[string]*fakeTunnel{}
	s := NewSide()
	s.IdleGrace = time.Hour
	s.start = func(c Config) (tunnel, error) {
		f := next(c.Transport)
		f.transport = c.Transport
		f.done = make(chan struct{})
		mu.Lock()
		raised[c.Transport] = f
		mu.Unlock()
		return f, nil
	}
	return s, func() map[string]*fakeTunnel {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]*fakeTunnel{}
		for k, v := range raised {
			out[k] = v
		}
		return out
	}
}

// The case the race is for: UDP to the resolvers dropped (RTK, 2026-12-03),
// TCP answering.
func TestSideRaceTakesTCPWhenUDPNeverComesUp(t *testing.T) {
	s, raised := raceSide(func(transport string) *fakeTunnel {
		if transport == TransportUDP {
			return &fakeTunnel{ready: make(chan struct{}), rt: ok("udp")}
		}
		return &fakeTunnel{rt: ok("tcp")}
	})
	defer s.Close()
	resp, err := s.Get(context.Background(), testConfig(), "http://a/", nil)
	if err != nil || string(resp.Body) != "tcp" || resp.Transport != TransportTCP {
		t.Fatalf("Get = %q via %q, %v; want the TCP session", resp.Body, resp.Transport, err)
	}
	r := raised()
	if len(r) != 2 {
		t.Fatalf("raised %v, want a UDP and a TCP tunnel", r)
	}
	eventually(t, r[TransportUDP].stopped, "the UDP tunnel that lost was left running")
	if r[TransportTCP].stopped() {
		t.Error("the winner was stopped")
	}
}

func TestSideRaceTakesTheFirstReady(t *testing.T) {
	udpReady, tcpReady := make(chan struct{}), make(chan struct{})
	s, raised := raceSide(func(transport string) *fakeTunnel {
		if transport == TransportUDP {
			return &fakeTunnel{ready: udpReady, rt: ok("udp")}
		}
		return &fakeTunnel{ready: tcpReady, rt: ok("tcp")}
	})
	defer s.Close()
	close(udpReady)
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(tcpReady)
	}()
	resp, err := s.Get(context.Background(), testConfig(), "http://a/", nil)
	if err != nil || resp.Transport != TransportUDP {
		t.Fatalf("Get via %q, %v; want UDP, ready first", resp.Transport, err)
	}
	eventually(t, raised()[TransportTCP].stopped, "the TCP tunnel that lost was left running")
}

func TestSideRaceFailsOnlyWhenBothFail(t *testing.T) {
	s, raised := raceSide(func(transport string) *fakeTunnel {
		return &fakeTunnel{readyErr: errors.New(transport + " gave up")}
	})
	defer s.Close()
	_, err := s.Get(context.Background(), testConfig(), "http://a/", nil)
	if !errors.Is(err, ErrNotReady) || !strings.Contains(err.Error(), "udp") || !strings.Contains(err.Error(), "tcp") {
		t.Fatalf("err = %v, want ErrNotReady naming both", err)
	}
	r := raised()
	eventually(t, func() bool { return r[TransportUDP].stopped() && r[TransportTCP].stopped() },
		"a tunnel without a session was left running")
}

func TestSideOneTransportRaisesOneTunnel(t *testing.T) {
	s, raised := raceSide(func(string) *fakeTunnel { return &fakeTunnel{rt: ok("x")} })
	defer s.Close()
	c := testConfig()
	c.Transport = TransportTCP
	resp, err := s.Get(context.Background(), c, "http://a/", nil)
	if err != nil || resp.Transport != TransportTCP || len(raised()) != 1 {
		t.Fatalf("Get via %q, %v, raised %v; want one TCP tunnel", resp.Transport, err, raised())
	}
}
