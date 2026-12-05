// wgkeybot (not upstream).

package dnstun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Response is what a side-channel GET brought back.
type Response struct {
	Status int
	Body   []byte
	// Transport is the session's: TransportUDP or TransportTCP.
	Transport string
}

// tunnel is what Side needs of a Handle; tests stand in a fake.
type tunnel interface {
	WaitReady(ctx context.Context) error
	HTTPClient(timeout time.Duration) *http.Client
	Stop()
	Done() <-chan struct{}
}

// Side raises the tunnel for a request and keeps it for IdleGrace after, so a
// follow-up request (a token exchange, then the account) does not pay for a
// second session; then it lets it go. One request at a time: the channel
// carries kilobytes, and a second caller waits for the first and reuses its
// session.
type Side struct {
	// ReadyTimeout bounds the wait for a session. On 2026-12-03 a lone hotspot
	// resolver took two MTU rounds, 82 s (the first round lost to the
	// micro-burst test, now off).
	ReadyTimeout time.Duration
	// RequestTimeout bounds one request once the session is up: example.com
	// took 2.1 and 10.6 s through it the same night.
	RequestTimeout time.Duration
	// IdleGrace is how long a session outlives its last request.
	IdleGrace time.Duration
	// BodyLimit caps what is read of a response.
	BodyLimit int64

	start func(Config) (tunnel, error) // nil: Start

	mu        sync.Mutex
	t         tunnel
	client    *http.Client // the session's, so a follow-up request reuses its TLS connection
	key       string
	transport string
	gen       uint64 // bumped on every use, so a stale idle timer stands down
	idle      *time.Timer
}

// NewSide is a Side with the defaults above.
func NewSide() *Side {
	return &Side{
		ReadyTimeout:   150 * time.Second,
		RequestTimeout: 60 * time.Second,
		IdleGrace:      30 * time.Second,
		BodyLimit:      256 << 10,
	}
}

// ErrNotReady: the tunnel did not get a session within ReadyTimeout (or ctx).
var ErrNotReady = errors.New("dnstun: no session")

// Get fetches target through the tunnel c describes with the given request
// headers (Accept is application/json unless headers say otherwise). A
// request that fails takes its session down with it: the next one starts
// afresh.
func (s *Side) Get(ctx context.Context, c Config, target string, headers map[string]string) (Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}

	key := configKey(c)
	if s.t != nil && (s.key != key || isDone(s.t)) {
		s.drop()
	}
	if s.t == nil {
		t, transport, err := s.raise(ctx, c)
		if err != nil {
			return Response{}, err
		}
		s.t, s.key, s.transport = t, key, transport
		s.client = t.HTTPClient(s.RequestTimeout)
	}

	resp, err := s.get(ctx, target, headers)
	if err != nil {
		s.drop()
		return Response{}, err
	}
	resp.Transport = s.transport

	t, gen := s.t, s.gen
	s.idle = time.AfterFunc(s.IdleGrace, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gen != gen || s.t != t {
			return
		}
		s.drop()
		s.idle = nil
	})
	return resp, nil
}

// Close takes the session down at once.
func (s *Side) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	if s.t != nil {
		s.drop()
	}
}

// drop ends the session and its connections; s.mu is held.
func (s *Side) drop() {
	if s.client != nil {
		s.client.CloseIdleConnections()
		s.client = nil
	}
	s.t.Stop()
	s.t = nil
}

// raise brings up the session c describes (raceTunnels).
func (s *Side) raise(ctx context.Context, c Config) (tunnel, string, error) {
	return raceTunnels(ctx, c, s.ReadyTimeout, s.startTunnel)
}

// raceTunnels brings up the session c describes within timeout. For
// TransportAuto it starts a UDP and a TCP client at once and keeps whichever
// gets a session first: on RTK LTE on 2026-12-03 UDP to third-party resolvers
// was dropped for minutes at a time while TCP to them answered, and a UDP-only
// start failed or took 15 s to 2 min, while trying TCP only after UDP gave up
// would cost the whole ready timeout. Both sessions cost the server a session
// for a second; the one that loses is closed.
func raceTunnels(ctx context.Context, c Config, timeout time.Duration, start func(Config) (tunnel, error)) (tunnel, string, error) {
	variants := []Config{c}
	if c.Transport == "" || c.Transport == TransportAuto {
		udp, tcp := c, c
		udp.Transport, tcp.Transport = TransportUDP, TransportTCP
		variants = []Config{udp, tcp}
	}

	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type result struct {
		t         tunnel
		transport string
		err       error
	}
	results := make(chan result, len(variants))
	started := 0
	var startErr error
	for _, v := range variants {
		t, err := start(v)
		if err != nil {
			startErr = err
			continue
		}
		started++
		go func() { results <- result{t, v.Transport, t.WaitReady(wctx)} }()
	}
	if started == 0 {
		return nil, "", startErr
	}

	var winner result
	var errs []error
	for range started {
		r := <-results
		if r.err == nil && winner.t == nil {
			winner = r
			cancel() // the other one's WaitReady returns now
			continue
		}
		go r.t.Stop() // Stop waits for the client; the caller need not
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.transport, r.err))
		}
	}
	if winner.t == nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotReady, errors.Join(errs...))
	}
	return winner.t, winner.transport, nil
}

// Raise brings up a session that the caller keeps for as long as it needs it
// (the reserve connection: dnstun_transport.go in the app), racing UDP and TCP
// as Side does, and returns it with the transport that won.
func Raise(ctx context.Context, c Config, timeout time.Duration) (*Handle, string, error) {
	t, transport, err := raceTunnels(ctx, c, timeout, func(c Config) (tunnel, error) {
		h, err := Start(c)
		if err != nil {
			return nil, err // not a nil *Handle in an interface
		}
		return h, nil
	})
	if err != nil {
		return nil, "", err
	}
	return t.(*Handle), transport, nil
}

func (s *Side) startTunnel(c Config) (tunnel, error) {
	if s.start != nil {
		return s.start(c)
	}
	h, err := Start(c)
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (s *Side) get(ctx context.Context, target string, headers map[string]string) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// One client per session: a new TLS handshake through the tunnel cost
	// 8.6-12.8 s on 2026-12-03, a request on an open connection about a second.
	resp, err := s.client.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, s.BodyLimit))
	if err != nil {
		return Response{}, err
	}
	return Response{Status: resp.StatusCode, Body: body}, nil
}

func isDone(t tunnel) bool {
	select {
	case <-t.Done():
		return true
	default:
		return false
	}
}

// configKey tells one tunnel config from another without keeping the key
// itself around as a map key or in a log.
func configKey(c Config) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%d\x00%s\x00%v\x00%d\x00%s\x00%s",
		strings.Join(c.Domains, ","), c.EncryptionKey, c.EncMethod, strings.Join(c.Resolvers, ","), c.Forward,
		c.MaxDownloadMTU, c.TicketFile, c.Transport)
	return hex.EncodeToString(h.Sum(nil)[:8])
}
