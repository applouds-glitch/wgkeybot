/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// withServerSource names the server as the credential source for one test, with
// the two ways to it replaced.
func withServerSource(t *testing.T, token string,
	direct func(context.Context, string, map[string]string) (int, []byte, error),
	tunnel func(context.Context, string, map[string]string) (int, []byte, string, error),
) {
	t.Helper()
	prevSrc, prevDirect, prevTunnel, prevOurs := credsSource.Load(), serverCredsDirect, serverCredsTunnel, serverCredsThroughOurs
	t.Cleanup(func() {
		credsSource.Store(prevSrc)
		serverCredsDirect, serverCredsTunnel, serverCredsThroughOurs = prevDirect, prevTunnel, prevOurs
	})
	setCredsSource("server", token, "2.9.0")
	// A state dir of its own: what the API's address did (api_route.go) is
	// remembered there, and one test's mark must not order the next one's ways.
	prevDir := stateDirPath()
	setStateDir(t.TempDir())
	t.Cleanup(func() { setStateDir(prevDir) })
	serverCredsDirect, serverCredsTunnel = direct, tunnel
	serverCredsThroughOurs = func(context.Context, string, map[string]string, []string) (int, []byte, error) {
		t.Error("asked through our tunnel, which is down")
		return 0, nil, errors.New("unexpected")
	}
	withOurTunnel(t, false, "")
}

// withOurTunnel sets our WireGuard tunnel up or down, with the config's DNS
// servers, for one test.
func withOurTunnel(t *testing.T, up bool, dns string) {
	t.Helper()
	ourTunnel.Lock()
	prevUp, prevDNS := ourTunnel.up, ourTunnel.dns
	ourTunnel.Unlock()
	t.Cleanup(func() {
		ourTunnel.Lock()
		ourTunnel.up, ourTunnel.dns = prevUp, prevDNS
		ourTunnel.Unlock()
	})
	setTunnelDNS(dns)
	noteTunnelUp(up)
}

// contractCreds is a 200 answer of the contract (2026-12-03), ending life from
// now.
func contractCreds(life time.Duration) string {
	end := time.Now().Add(life).Unix()
	return fmt.Sprintf(`{"username":"%d:abc","credential":"secret","servers":["155.212.199.165:19302","95.163.34.10:3478"],"expires_at":%d}`, end, end)
}

// okCreds is an answer good for hours, for the tests that do not look at its
// lifetime: computed once, it shrinks as the suite runs.
var okCreds = contractCreds(7*time.Hour + 30*time.Minute)

func TestServerCredsAreAskedDirectlyWithTheAppsSession(t *testing.T) {
	var got map[string]string
	tunnelAsked := false
	withServerSource(t, " tok-1 ",
		func(_ context.Context, target string, h map[string]string) (int, []byte, error) {
			if target != serverCredsURL {
				t.Errorf("asked %q", target)
			}
			got = h
			return 200, []byte(contractCreds(7*time.Hour + 30*time.Minute)), nil
		},
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			tunnelAsked = true
			return 0, nil, "", errors.New("unexpected")
		})

	user, pass, addrs, life, err := fetchServerCreds(context.Background(), "ignored-link")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(user, ":abc") || pass != "secret" || len(addrs) != 2 || life < 27000-2 || life > 27000 {
		t.Errorf("got %q %q %v %d", user, pass, addrs, life)
	}
	if got["Authorization"] != "Bearer tok-1" || got["X-App-Version"] != "2.9.0" || got["Accept"] != "application/json" {
		t.Errorf("headers %v", got)
	}
	if tunnelAsked {
		t.Error("the DNS tunnel was asked although the server answered directly")
	}
}

// A whitelist: the direct request gets no answer at all, the tunnel does.
func TestServerCredsGoThroughTheDNSTunnelWhenTheServerCannotBeReached(t *testing.T) {
	var tunnelHeaders map[string]string
	withServerSource(t, "tok",
		func(context.Context, string, map[string]string) (int, []byte, error) {
			return 0, nil, errors.New("dial tcp: i/o timeout")
		},
		func(_ context.Context, _ string, h map[string]string) (int, []byte, string, error) {
			tunnelHeaders = h
			return 200, []byte(okCreds), "tcp", nil
		})

	user, _, _, _, err := fetchServerCreds(context.Background(), "")
	if err != nil || user == "" {
		t.Fatalf("got %q, %v", user, err)
	}
	if tunnelHeaders["Authorization"] != "Bearer tok" {
		t.Errorf("the tunnel request lost the session: %v", tunnelHeaders)
	}
}

// An answer from the server is its word: the tunnel would hear the same.
func TestAServerAnswerIsNotAskedAgainThroughTheTunnel(t *testing.T) {
	for _, status := range []int{401, 429, 503} {
		tunnelAsked := false
		withServerSource(t, "tok",
			func(context.Context, string, map[string]string) (int, []byte, error) {
				return status, []byte(`{"error":"no"}`), nil
			},
			func(context.Context, string, map[string]string) (int, []byte, string, error) {
				tunnelAsked = true
				return 200, []byte(okCreds), "udp", nil
			})
		_, _, _, _, err := fetchServerCreds(context.Background(), "")
		if err == nil || tunnelAsked {
			t.Errorf("HTTP %d: err %v, tunnel asked %v", status, err, tunnelAsked)
		}
	}
}

func TestServerCredsFailuresAreTold(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"session refused", 401, `{"error":"subscription expired"}`, errServerCredsUnauthorized},
		{"mint empty", 503, `{"error":"creds temporarily unavailable"}`, errServerCredsUnavailable},
		{"throttled", 429, `{"error":"too many requests"}`, errServerCredsUnavailable},
		{"gateway", 502, `<html>`, errServerCredsUnavailable},
		{"not JSON", 200, `<html>`, errServerCredsUnavailable},
		{"no credential", 200, `{"username":"u","servers":["1.2.3.4:3478"]}`, errServerCredsUnavailable},
		{"no relay", 200, `{"username":"u","credential":"c","servers":["not an address"]}`, errServerCredsUnavailable},
	} {
		_, _, _, _, err := parseServerCreds(tc.status, []byte(tc.body), time.Now())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error names the credential", tc.name)
		}
	}
	// What the session refusal said reaches the log, a credential never.
	_, _, _, _, err := parseServerCreds(401, []byte(`{"error":"subscription expired"}`), time.Now())
	if err == nil || !strings.Contains(err.Error(), "subscription expired") {
		t.Errorf("401 lost the server's reason: %v", err)
	}
}

// A server that names relays as TURN URLs rather than resolved addresses.
func TestServerCredsTakeTurnURLs(t *testing.T) {
	_, _, addrs, _, err := parseServerCreds(200, []byte(
		`{"username":"u","credential":"c","urls":["turn:155.212.199.165:19302?transport=udp","turns:95.163.34.10:443?transport=tcp"]}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 || addrs[0] != "155.212.199.165:19302" || addrs[1] != "95.163.34.10:443" {
		t.Errorf("addrs %v", addrs)
	}
}

func TestServerCredsNeedTheAppsSession(t *testing.T) {
	withServerSource(t, "", nil, nil)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnauthorized) {
		t.Errorf("no token: %v", err)
	}
	setCredsSource("vk", "tok", "2.9.0")
	if _, ok := serverCredsSource(); ok {
		t.Error("the VK source read as the server")
	}
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnauthorized) {
		t.Errorf("VK source: %v", err)
	}
}

func TestServerCredsKeyIsItsOwn(t *testing.T) {
	k := serverCredsKey("tok")
	if k == serverCredsKey("other") || k == vkAccountKey("tok") || strings.Contains(k, "tok") {
		t.Errorf("key %q", k)
	}
	if !strings.HasPrefix(k, "server:") {
		t.Errorf("key %q does not say whose it is", k)
	}
}

// The subscription running out mid-session ends it, as a call needing an
// account does; an empty mint is waited out.
func TestServerRefusalIsTerminalMidSession(t *testing.T) {
	if !isTerminalCredError(errServerCredsUnauthorized) {
		t.Error("a refused session is retried forever")
	}
	if isTerminalCredError(errServerCredsUnavailable) {
		t.Error("an empty mint ends the session")
	}
}

// No answer from the server by any way tried is told apart from an answer
// without a credential: the start says "this network" for the one (-10) and
// "later" for the other (-9). A user's log of 2026-12-04 had the API's address
// reset on mobile data and the DNS tunnel get through no resolver, and the
// text said the server was not granting access.
func TestServerCredsNoAnswerAtAllIsUnreachable(t *testing.T) {
	refused := func(context.Context, string, map[string]string) (int, []byte, error) {
		return 0, nil, errors.New("dial tcp 192.0.2.10:443: connect: connection refused")
	}
	noSession := func(context.Context, string, map[string]string) (int, []byte, string, error) {
		return 0, nil, "", errors.New("dnstun: no session")
	}
	noCreds := func(context.Context, string, map[string]string) (int, []byte, string, error) {
		return 503, []byte(`{"error":"no creds"}`), "tcp", nil
	}

	withServerSource(t, "tok", refused, noSession)
	_, _, _, _, err := fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerCredsUnavailable) || !errors.Is(err, errServerUnreachable) {
		t.Errorf("direct and DNS tunnel without an answer: %v", err)
	}
	// Still the kind a slot keeps its old credential through.
	if isTerminalCredError(err) {
		t.Error("an unreachable server ends the session")
	}

	withServerSource(t, "tok", refused, noCreds)
	_, _, _, _, err = fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerCredsUnavailable) || errors.Is(err, errServerUnreachable) {
		t.Errorf("an answer through the DNS tunnel read as no answer: %v", err)
	}

	// Our tunnel up: through it and directly, both without an answer.
	withServerSource(t, "tok", refused, noSession)
	withOurTunnel(t, true, "10.2.0.1")
	serverCredsThroughOurs = func(context.Context, string, map[string]string, []string) (int, []byte, error) {
		return 0, nil, errors.New("dial tcp: i/o timeout")
	}
	_, _, _, _, err = fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerUnreachable) {
		t.Errorf("our tunnel and direct without an answer: %v", err)
	}
}

// The contract's 503 while the mint has nothing.
func TestServerCredsNoCredsIsUnavailable(t *testing.T) {
	_, _, _, _, err := parseServerCreds(503, []byte(`{"error":"no creds"}`), time.Now())
	if !errors.Is(err, errServerCredsUnavailable) || !strings.Contains(err.Error(), "no creds") {
		t.Errorf("503: %v", err)
	}
}

// The lifetime is expires_at less the device's clock; ttl only without it.
func TestServerCredsLifetimeIsExpiresAtLessTheClock(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"contract", `{"username":"1782857000:1","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782857000}`, 7000},
		{"expires_at wins over ttl", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782857000,"ttl":60}`, 7000},
		{"ttl alone", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"ttl":3600}`, 3600},
		{"neither", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"]}`, 0},
		// A clock that stands past the end: the server called the credential
		// good, so it is taken, with no lifetime (credsDeadlines' fallback).
		{"clock ahead", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782849000}`, 0},
	} {
		user, _, addrs, life, err := parseServerCreds(200, []byte(tc.body), now)
		if err != nil || user == "" || len(addrs) != 1 {
			t.Errorf("%s: %q %v %v", tc.name, user, addrs, err)
		}
		if life != tc.want {
			t.Errorf("%s: lifetime %d, want %d", tc.name, life, tc.want)
		}
	}
}

func TestCredsDeadlines(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	near := func(got, want time.Time) bool { d := got.Sub(want); return d > -time.Second && d < time.Second }

	// Hours: due 25 minutes before the end.
	due, valid := credsDeadlines(7000, "1782857000:1", now)
	if !near(valid, time.Unix(1_782_857_000, 0)) || !near(due, valid.Add(-25*time.Minute)) {
		t.Errorf("7000 s: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// Under twice that: half way, not at once.
	due, valid = credsDeadlines(1800, "u", now)
	if !near(valid, now.Add(30*time.Minute)) || !near(due, now.Add(15*time.Minute)) {
		t.Errorf("1800 s: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// Days: no further than the cache's cap, the end as stated.
	due, valid = credsDeadlines(3*86400, "u", now)
	if !near(due, now.Add(time.Duration(defaultCycleSecs)*time.Second)) || !near(valid, now.Add(72*time.Hour)) {
		t.Errorf("3 days: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// VK states nothing: as before, and no end to keep it by.
	stamp := now.Add(6 * time.Hour)
	due, valid = credsDeadlines(0, stampedUser(stamp, "vk"), now)
	if !valid.IsZero() || !near(due, stamp.Add(-credentialExpiryBuffer)) {
		t.Errorf("VK: due %v valid %v", due.Sub(now), valid)
	}
}

func TestKeepCredsOnFailure(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	held := TurnCredentials{Username: "u", Password: "p", Link: "L", ExpiresAt: now.Add(-time.Second), ValidUntil: now.Add(20 * time.Minute)}
	empty := fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")

	next, ok := keepCredsOnFailure(held, "L", empty, 0, now)
	if !ok || next != now.Add(30*time.Second) {
		t.Errorf("first failure: %v %v", ok, next.Sub(now))
	}
	if next, _ = keepCredsOnFailure(held, "L", empty, 2, now); next != now.Add(2*time.Minute) {
		t.Errorf("third failure waits %v", next.Sub(now))
	}
	if next, _ = keepCredsOnFailure(held, "L", empty, 40, now); next != now.Add(5*time.Minute) {
		t.Errorf("the backoff grows past its cap: %v", next.Sub(now))
	}
	// Never past the end, less the margin a new allocation needs.
	short := held
	short.ValidUntil = now.Add(3 * time.Minute)
	if next, ok = keepCredsOnFailure(short, "L", empty, 3, now); !ok || next != short.ValidUntil.Add(-cacheSafetyMargin) {
		t.Errorf("near the end: %v %v", ok, next.Sub(now))
	}

	for name, tc := range map[string]struct {
		prev TurnCredentials
		link string
		err  error
	}{
		"session refused": {held, "L", fmt.Errorf("%w: HTTP 401", errServerCredsUnauthorized)},
		"stopped":         {held, "L", context.Canceled},
		"other link":      {held, "M", empty},
		"VK credential":   {TurnCredentials{Username: "u", Link: "L", ExpiresAt: now.Add(-time.Second)}, "L", empty},
		"ended":           {TurnCredentials{Username: "u", Link: "L", ValidUntil: now.Add(30 * time.Second)}, "L", empty},
		"empty slot":      {TurnCredentials{}, "L", empty},
	} {
		if _, ok := keepCredsOnFailure(tc.prev, tc.link, tc.err, 0, now); ok {
			t.Errorf("%s: kept", name)
		}
	}
}

// The contract's client cycle on the slot: an answer, its successor due ahead
// of the end, a 503 that keeps the old one with a backoff, the successor.
func TestServerCredsSlotKeepsTheOldCredentialUntilASuccessorComes(t *testing.T) {
	withTurnCredsFile(t)
	startTurnCreds([]string{credsLinkA}, time.Now())

	var answer struct {
		user string
		err  error
	}
	fetch := func(context.Context, string) (string, string, []string, int, error) {
		if answer.err != nil {
			return "", "", nil, 0, answer.err
		}
		return answer.user, "p", credsRelays, 7200, nil
	}
	answer.user = "old"
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("first fetch: %q %v", u, err)
	}
	cache := getStreamCache(0)
	if d := time.Until(cache.creds.ExpiresAt); d < 94*time.Minute || d > 95*time.Minute {
		t.Errorf("due in %v, want 25 min before the 2 h end", d)
	}
	if credsDueAhead(0, credsLinkA, time.Now()) {
		t.Error("due at once")
	}

	// Due; the server is empty.
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	if !credsDueAhead(0, credsLinkA, time.Now()) {
		t.Fatal("not due")
	}
	answer.err = fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("503 lost the old credential: %q %v", u, err)
	}
	if d := time.Until(cache.creds.ExpiresAt); d < 29*time.Second || d > 30*time.Second {
		t.Errorf("first retry in %v", d)
	}
	// Kept on disk with its end: the next process keeps it too.
	restartTurnCreds([]string{credsLinkA}, time.Now())
	cache = getStreamCache(0)
	if cache.creds.Username != "old" || time.Until(cache.creds.ValidUntil) < 119*time.Minute {
		t.Fatalf("restart: %q, good for %v", cache.creds.Username, time.Until(cache.creds.ValidUntil))
	}
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("503 after the restart: %q %v", u, err)
	}
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	getCredsCached(context.Background(), credsLinkA, 0, fetch)
	if d := time.Until(cache.creds.ExpiresAt); d < 59*time.Second || d > 60*time.Second {
		t.Errorf("second retry in %v, want the backoff doubled", d)
	}

	// The successor comes: the backoff starts over.
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	answer.user, answer.err = "new", nil
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "new" {
		t.Fatalf("successor: %q %v", u, err)
	}
	if cache.keptTries != 0 {
		t.Errorf("keptTries %d after a successor", cache.keptTries)
	}

	// Refused by the relays: not kept for want of a successor.
	refreshGroupCreds(0, "new")
	answer.err = fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err == nil {
		t.Errorf("a refused credential was served again: %q", u)
	}
}

func TestRenewServerCredsAheadFetchesTheSuccessorOfADueSlot(t *testing.T) {
	withTurnCredsFile(t)
	setStreamsPerCred(4)
	links := []string{credsLinkA, credsLinkB}
	startTurnCreds(links, time.Now())
	prevTick := serverCredsRenewTick
	serverCredsRenewTick = 5 * time.Millisecond
	t.Cleanup(func() { serverCredsRenewTick = prevTick })

	fetched := make(chan string, 8)
	n := 0
	fetch := func(_ context.Context, link string) (string, string, []string, int, error) {
		n++
		fetched <- link
		return fmt.Sprintf("u%d", n), "p", credsRelays, 7200, nil
	}
	for g, lk := range links {
		if _, _, _, err := getCredsCached(context.Background(), lk, g*4, fetch); err != nil {
			t.Fatal(err)
		}
		<-fetched
	}
	// Group 1 due, group 0 not.
	getStreamCache(4).creds.ExpiresAt = time.Now().Add(-time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { renewServerCredsAhead(ctx, links, fetch); close(done) }()
	select {
	case lk := <-fetched:
		if lk != credsLinkB {
			t.Errorf("renewed %q, not the due group's link", lk)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the due slot was not renewed")
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	select {
	case lk := <-fetched:
		t.Errorf("renewed %q as well", lk)
	default:
	}
	if u := getStreamCache(4).creds.Username; u != "u3" {
		t.Errorf("group 1 holds %q", u)
	}
	if u := getStreamCache(0).creds.Username; u != "u1" {
		t.Errorf("group 0 holds %q", u)
	}
}

// With our tunnel up — a renewal, a rotation — the request goes through it,
// resolving with the config's DNS, and the DNS tunnel is never started
// (2026-12-03).
func TestWithOurTunnelUpServerCredsGoThroughIt(t *testing.T) {
	var resolvers []string
	withServerSource(t, "tok",
		func(context.Context, string, map[string]string) (int, []byte, error) {
			t.Error("asked directly although our tunnel answered")
			return 0, nil, errors.New("unexpected")
		},
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was started with our tunnel up")
			return 0, nil, "", errors.New("unexpected")
		})
	withOurTunnel(t, true, "10.2.0.1, 10.2.0.2")
	serverCredsThroughOurs = func(_ context.Context, target string, h map[string]string, dns []string) (int, []byte, error) {
		if target != serverCredsURL || h["Authorization"] != "Bearer tok" {
			t.Errorf("asked %q with %v", target, h)
		}
		resolvers = dns
		return 200, []byte(okCreds), nil
	}
	if user, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil || user == "" {
		t.Fatalf("got %q, %v", user, err)
	}
	if len(resolvers) != 2 || resolvers[0] != "10.2.0.1:53" || resolvers[1] != "10.2.0.2:53" {
		t.Errorf("resolved with %v, not the config's DNS", resolvers)
	}

	// A config without DNS: the fallback servers, through the tunnel as well.
	setTunnelDNS("")
	fetchServerCreds(context.Background(), "")
	if len(resolvers) != len(tetherFallbackDNS) || resolvers[0] != tetherFallbackDNS[0] {
		t.Errorf("no DNS in the config: resolved with %v", resolvers)
	}
}

// Through our tunnel failing — the relays carry nothing just then — the
// request goes directly, and still never through the DNS tunnel.
func TestWithOurTunnelUpAFailureGoesDirectNotToTheDNSTunnel(t *testing.T) {
	for _, directWorks := range []bool{true, false} {
		directAsked := false
		withServerSource(t, "tok",
			func(context.Context, string, map[string]string) (int, []byte, error) {
				directAsked = true
				if directWorks {
					return 200, []byte(okCreds), nil
				}
				return 0, nil, errors.New("dial tcp: i/o timeout")
			},
			func(context.Context, string, map[string]string) (int, []byte, string, error) {
				t.Error("the DNS tunnel was started with our tunnel up")
				return 0, nil, "", errors.New("unexpected")
			})
		withOurTunnel(t, true, "10.2.0.1")
		serverCredsThroughOurs = func(context.Context, string, map[string]string, []string) (int, []byte, error) {
			return 0, nil, errors.New("dial tcp: i/o timeout")
		}
		_, _, _, _, err := fetchServerCreds(context.Background(), "")
		if !directAsked {
			t.Errorf("direct works %v: not asked directly", directWorks)
		}
		if directWorks && err != nil {
			t.Errorf("direct works: %v", err)
		}
		if !directWorks && !errors.Is(err, errServerCredsUnavailable) {
			t.Errorf("nothing works: %v", err)
		}
	}
}

// Our tunnel coming up while the direct request waited: the DNS tunnel is not
// started after all.
func TestServerCredsSkipTheDNSTunnelWhenOurTunnelCameUpMeanwhile(t *testing.T) {
	withServerSource(t, "tok",
		func(context.Context, string, map[string]string) (int, []byte, error) {
			noteTunnelUp(true)
			return 0, nil, errors.New("dial tcp: i/o timeout")
		},
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was started with our tunnel up")
			return 0, nil, "", errors.New("unexpected")
		})
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnavailable) {
		t.Errorf("got %v", err)
	}
}
