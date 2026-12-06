/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

// #include <stdlib.h>
import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun"
)

// Credentials from our server: the user's other way onto VK's relays besides a
// VK account of their own (vk_account.go). The bot's GET /api/v1/turn-creds
// checks the subscription of the app's session and hands out a credential the
// server minted from one of its own VK accounts (turn-mintd); this phone never
// talks to VK for it. The user picks one or the other in the app
// (CredentialSource), which says which before every start: wgSetCredsSource.
//
// One credential per fetch, never shared: VK lets a TURN username hold about
// ten allocations (486 past them, turn-mintd's README), and one device's
// streams take eight to ten.

// credsSourceState is the app's word on where this start's credentials come
// from (mode), with the app's session token and version for our server.
type credsSourceState struct {
	mode       string
	token      string
	appVersion string
}

// The credential modes (CredentialSource in the app). VK Teams is the default
// since 2026-12-06 (vk_teams.go): a guest first, our server behind it, never
// the VK account (the user's call). The other two are the user's own decision
// in Settings and go alone.
const (
	credsModeVK     = "vk"     // the signed-in VK account (vk_account.go)
	credsModeServer = "server" // our server only
	credsModeTeams  = "teams"  // VK Teams first, then our server
)

var credsSource atomic.Pointer[credsSourceState]

// wgSetCredsSource names the credential mode of the next start — "teams",
// "server" or "vk" (anything else) — with the app's access token and version
// (X-App-Version) for our server, which the Teams mode needs too: its reserve.
// TurnProxyManager sets it before every start, as it does the VK account
// (wgSetVkAccount, empty but in the account mode).
//
//export wgSetCredsSource
func wgSetCredsSource(sourceC, tokenC, appVersionC *C.char) {
	setCredsSource(C.GoString(sourceC), C.GoString(tokenC), C.GoString(appVersionC))
}

func setCredsSource(source, token, appVersion string) {
	mode := credsModeVK
	switch strings.TrimSpace(source) {
	case credsModeServer:
		mode = credsModeServer
	case credsModeTeams:
		mode = credsModeTeams
	}
	credsSource.Store(&credsSourceState{
		mode:       mode,
		token:      strings.TrimSpace(token),
		appVersion: strings.TrimSpace(appVersion),
	})
}

// credsSourceMode is the mode the app named, VK without a word from it.
func credsSourceMode() string {
	if s := credsSource.Load(); s != nil {
		return s.mode
	}
	return credsModeVK
}

// serverCredsSource is the app's session for our server when this start may
// take credentials from it: the server chosen, or VK Teams, whose reserve it
// is. ok false otherwise.
func serverCredsSource() (credsSourceState, bool) {
	s := credsSource.Load()
	if s == nil {
		return credsSourceState{}, false
	}
	if s.mode == credsModeServer || s.mode == credsModeTeams {
		return *s, true
	}
	return credsSourceState{}, false
}

// serverCredsKey is the creds store's key (loadTurnCreds) for the server's
// credentials under one app session: never a VK sign-in's (vkAccountKey), so
// switching sources drops what the other fetched, and never the token itself.
func serverCredsKey(token string) string {
	sum := sha256.Sum256([]byte("wgkeybot server creds\x00" + token))
	return serverCredsKeyPrefix + hex.EncodeToString(sum[:8])
}

// serverCredsKeyPrefix starts every serverCredsKey; teamsCredsKeyPrefix comes
// before it in the VK Teams mode (wgTurnProxyStart), so a change of mode drops
// what the other fetched.
const (
	serverCredsKeyPrefix = "server:"
	teamsCredsKeyPrefix  = "teams+"
)

// serverCredsPath is the credentials' path on either address of the API
// (api_route.go); serverCredsURL, on its own address, is what goes through our
// tunnel and through the DNS tunnel, whose exits reach that address.
const (
	serverCredsPath = "/api/v1/turn-creds"
	serverCredsURL  = apiPrimaryBase + serverCredsPath
)

// errServerCredsUnauthorized: the server will not serve this session — 401, a
// session it does not know or a subscription that ran out. Another stream
// count or a retry asks the same; the start ends (startServerCredsUnauthorized).
var errServerCredsUnauthorized = errors.New("SERVER_CREDS_UNAUTHORIZED")

// errServerCredsUnavailable: no credential this time — the server could not be
// reached directly, at the mirror or through the DNS tunnel, its mint has none ready (503), or
// it throttles (429). A worker retries later; a start in which every group got
// this ends at once (startServerCredsUnavailable).
var errServerCredsUnavailable = errors.New("SERVER_CREDS_UNAVAILABLE")

// errServerUnreachable marks an errServerCredsUnavailable that had no answer
// from the server at all, by any way tried: the network did not let us
// through, the server did not say it had nothing. A start in which every group
// got this ends with startServerUnreachable, whose text says so and points to
// another network or the user's own VK account. A user's log of 2026-12-04:
// on mobile data the API's address reset the connection within 30 ms and the
// DNS tunnel got through no resolver, while the server answered from
// elsewhere; the text said the server "is not granting access right now".
var errServerUnreachable = errors.New("SERVER_UNREACHABLE")

// serverCredsDirectTimeout bounds the whole direct request, as ApiClient's
// direct request in the app: a whitelist drops the SYN or the TLS reply, and
// the DNS tunnel only starts once this gives up. 8 s until 2026-12-04, then 3 s
// (the user's call: not to wait long); the direct fetch took 0.75 s on Tele2
// LTE that night. var: tests shrink it.
var serverCredsDirectTimeout = 3 * time.Second

// serverCredsTunnelTimeout bounds the request through the DNS tunnel, session
// included: 2-5 s on 2026-12-03, as DnsTunnelFallback.TIMEOUT_MS in the app.
var serverCredsTunnelTimeout = 45 * time.Second

// dnstunTicketFileName is the file in the app's files directory where the DNS
// tunnel keeps its TLS session tickets: the app's own fallback for the config
// API (DnsTunnelFallback) uses the same one, so either resumes the other's.
const dnstunTicketFileName = "dnstun_tls.json"

// serverCredsThroughOursTimeout bounds a request through our own WireGuard
// tunnel: DNS, TCP and TLS over the relays, about a second when it carries.
// var: tests shrink it.
var serverCredsThroughOursTimeout = 10 * time.Second

// serverCredsDirect, serverCredsTunnel and serverCredsThroughOurs are the ways
// to the server — over the physical network, through the DNS tunnel, through
// our own WireGuard tunnel; tests replace them. Each returns the status and the
// body, or an error for a request that got no answer at all.
var (
	serverCredsDirect      = serverCredsGetDirect
	serverCredsTunnel      = serverCredsGetTunnel
	serverCredsThroughOurs = serverCredsGetThroughOurs
)

// fetchServerCreds is the fetchFunc of a start whose credentials come from our
// server. The link is not the server's business: the credential is the
// account's, good for any call (turn-mintd joins calls of its own).
//
// The way to the server depends on our tunnel (ourTunnelPath). Down — a start,
// whose fetch comes before WireGuard — directly (the API's address and its
// mirror, in apiDirectWays' order), and through the DNS tunnel when neither
// gets an answer. Up — the renewal ahead of the credential's end, a rotation
// after a relay refused it — through the tunnel itself, then directly, and
// never through the DNS tunnel (the user's rule, 2026-12-03): the relays that
// carry the tunnel reach our API under a whitelist too.
func fetchServerCreds(ctx context.Context, _ string) (string, string, []string, int, error) {
	src, ok := serverCredsSource()
	if !ok || src.token == "" {
		return "", "", nil, 0, fmt.Errorf("%w: the app has no session", errServerCredsUnauthorized)
	}
	headers := map[string]string{
		"Accept":        "application/json",
		"Authorization": "Bearer " + src.token,
	}
	if src.appVersion != "" {
		headers["X-App-Version"] = src.appVersion
	}

	var (
		how    string
		status int
		body   []byte
		err    error
	)
	if dns, up := ourTunnelPath(); up {
		how = "through our tunnel"
		status, body, err = serverCredsThroughOurs(ctx, serverCredsURL, headers, dns)
		if err != nil && ctx.Err() == nil {
			turnLog("[Server Creds] through our tunnel failed (%v) — directly", err)
			how, status, body, err = serverCredsDirectWays(ctx, headers, true)
		}
	} else {
		how, status, body, err = serverCredsDirectWays(ctx, headers, false)
		// Asked again, not reused: the tunnel may have come up during the
		// direct requests' wait.
		if _, up := ourTunnelPath(); up && err != nil && ctx.Err() == nil {
			turnLog("[Server Creds] %s failed (%v) — our tunnel is up now: not trying the DNS tunnel", how, err)
		} else if err != nil && ctx.Err() == nil {
			turnLog("[Server Creds] %s failed (%v) — through the DNS tunnel", how, err)
			how = "dns tunnel"
			var transport string
			status, body, transport, err = serverCredsTunnel(ctx, serverCredsURL, headers)
			if transport != "" {
				how += " over " + transport
			}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", "", nil, 0, ctx.Err()
		}
		return "", "", nil, 0, fmt.Errorf("%w: %w: %v", errServerCredsUnavailable, errServerUnreachable, err)
	}
	user, pass, addrs, life, err := parseServerCreds(status, body, time.Now())
	if err != nil {
		turnLog("[Server Creds] %s: %v", how, err)
		return "", "", nil, 0, err
	}
	noteCredOrigin(user, credOriginServer)
	turnLog("[Server Creds] credential %s from our server (%s), %d relay(s), good for %ds", credsTag(user), how, len(addrs), life)
	return user, pass, addrs, life, nil
}

// errAPIDirectSkipped: no direct way was left to try — a debug build's
// `api=dnstun` (apiDebugOverride) took both out, or `api=mirror` the API's
// own address in a library without a mirror.
var errAPIDirectSkipped = errors.New("direct requests skipped (debug api= override)")

// serverCredsDirectWays asks the server over the physical network, the API's
// own address and its mirror in apiDirectWays' order, until one answers; an
// answer, whatever its status, ends the walk. how names the way that answered,
// or the last one tried. What the API's own address did is remembered
// (apiNotePrimary) — never when the fetch itself was cancelled, which says
// nothing about the network.
func serverCredsDirectWays(ctx context.Context, headers map[string]string, ourTunnelUp bool) (how string, status int, body []byte, err error) {
	for _, way := range apiDirectWays(apiMirrorFirst(time.Now()), apiDebugOverride(), ourTunnelUp) {
		base := way.base()
		if base == "" {
			continue // no mirror built in
		}
		if how != "" {
			turnLog("[Server Creds] %s failed (%v) — %s", how, err, way)
		}
		how = way.String()
		status, body, err = serverCredsDirect(ctx, base+serverCredsPath, headers)
		if err != nil && way == apiWayMirror {
			// Its errors name the host the source keeps masked, and the start's
			// error carries them on.
			err = errors.New(dnstun.RedactMirror(err.Error()))
		}
		if ctx.Err() != nil {
			return how, 0, nil, ctx.Err()
		}
		if way == apiWayPrimary {
			apiNotePrimary(err == nil, time.Now())
		}
		if err == nil {
			return how, status, body, nil
		}
	}
	if how == "" {
		return "direct", 0, nil, errAPIDirectSkipped
	}
	return how, 0, nil, err
}

// serverCredsResponse is the bot's answer (api_v1_turn_creds, main.py). The
// contract (2026-12-03): 200 with username, credential, servers and
// expires_at; 503 {"error":"no creds"} while the mint has none.
type serverCredsResponse struct {
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	Servers    []string `json:"servers"` // "ip:port", without "turn:" or a query
	URLs       []string `json:"urls"`    // "turn:host:port?transport=…", should a server send those instead
	// ExpiresAt is when the credential ends, Unix seconds UTC; always ahead
	// when the server hands it out. The username carries the same stamp, but
	// the contract says to read this.
	ExpiresAt int64  `json:"expires_at"`
	TTL       int    `json:"ttl"` // seconds left: the bot's answer before expires_at
	Error     string `json:"error"`
}

// parseServerCreds reads the server's answer: the credential, its relays and
// how many seconds it has left by the device's clock at now — expires_at less
// now, else ttl. A device clock that stands past expires_at gets 0, no
// lifetime, as from VK: the slot then keeps the credential for
// credentialLifetime and the relays' refusal replaces it (credsDeadlines);
// refusing a credential the server calls good would leave a phone with a wrong
// clock with no tunnel at all. The errors name the status and the server's own
// error text, never the credential.
func parseServerCreds(status int, body []byte, now time.Time) (string, string, []string, int, error) {
	var r serverCredsResponse
	jsonErr := json.Unmarshal(body, &r)
	switch {
	case status == http.StatusUnauthorized:
		return "", "", nil, 0, fmt.Errorf("%w: HTTP 401 %q", errServerCredsUnauthorized, r.Error)
	case status != http.StatusOK:
		// 503: the mint has nothing ready; 429: too many; 5xx: the server.
		return "", "", nil, 0, fmt.Errorf("%w: HTTP %d %q", errServerCredsUnavailable, status, r.Error)
	case jsonErr != nil:
		return "", "", nil, 0, fmt.Errorf("%w: unreadable answer", errServerCredsUnavailable)
	}
	addrs := slices.Clone(r.Servers)
	if len(addrs) == 0 {
		for _, u := range r.URLs {
			addrs = append(addrs, strings.TrimPrefix(strings.TrimPrefix(strings.Split(u, "?")[0], "turn:"), "turns:"))
		}
	}
	addrs = slices.DeleteFunc(addrs, func(a string) bool {
		_, _, err := net.SplitHostPort(strings.TrimSpace(a))
		return err != nil
	})
	if r.Username == "" || r.Credential == "" || len(addrs) == 0 {
		return "", "", nil, 0, fmt.Errorf("%w: answer without a credential or relays", errServerCredsUnavailable)
	}
	life := r.TTL
	if r.ExpiresAt > 0 {
		life = max(int(r.ExpiresAt-now.Unix()), 0)
		if life == 0 {
			turnLog("[Server Creds] the credential ends %ds before this device's clock — the clock is off; lifetime unknown",
				now.Unix()-r.ExpiresAt)
		}
	}
	return r.Username, r.Credential, addrs, max(life, 0), nil
}

// serverCredsGetDirect asks the server over the physical network: dialled and
// protected as every VK request is (getCustomDialContext), so a fetch made
// while the tunnel is up does not go into it.
func serverCredsGetDirect(ctx context.Context, target string, headers map[string]string) (int, []byte, error) {
	return serverCredsGet(ctx, target, headers, serverCredsDirectTimeout, getCustomDialContext)
}

// serverCredsGetThroughOurs asks the server through our own WireGuard tunnel:
// neither the sockets nor the resolver's are protected, so Android routes them
// into the VPN, the app being inside it (GoBackend), and the name is resolved
// by dns — the tunnel's DNS servers, reached through it, as for a tethered
// client (newTunnelResolver).
func serverCredsGetThroughOurs(ctx context.Context, target string, headers map[string]string, dns []string) (int, []byte, error) {
	dialer := &net.Dialer{Timeout: serverCredsThroughOursTimeout, Resolver: newTunnelResolver(dns)}
	return serverCredsGet(ctx, target, headers, serverCredsThroughOursTimeout, dialer.DialContext)
}

// serverCredsGet is one GET of target within timeout, its connections dialled
// by dial.
func serverCredsGet(ctx context.Context, target string, headers map[string]string, timeout time.Duration,
	dial func(context.Context, string, string) (net.Conn, error),
) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{
		DialContext:         dial,
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   true,
	}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, withoutURL(err) // the error would print the URL
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// serverCredsGetTunnel asks through the DNS tunnel (dnstun_side.go), the
// built-in server and resolvers after the network's own: the way left when a
// whitelist stops the API itself.
func serverCredsGetTunnel(ctx context.Context, target string, headers map[string]string) (int, []byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, serverCredsTunnelTimeout)
	defer cancel()
	cfg := dnstun.Config{Resolvers: networkResolversForTunnel()}
	if dir := stateDirPath(); dir != "" {
		cfg.TicketFile = filepath.Join(dir, dnstunTicketFileName)
	}
	cfg, err := dnstun.WithBuiltin(cfg)
	if err != nil {
		return 0, nil, "", err
	}
	if u, err := url.Parse(target); err == nil {
		turnLog("[DNS Tunnel] GET %s via %d resolver(s)", u.Host, len(cfg.Resolvers))
	}
	resp, err := dnstunSide.Get(ctx, cfg, target, headers)
	if err != nil {
		return 0, nil, "", withoutURL(err)
	}
	return resp.Status, resp.Body, resp.Transport, nil
}

// networkResolversForTunnel is the current network's own DNS servers
// (InitSystemDns), without the predefined ones that follow them in the list.
func networkResolversForTunnel() []string {
	var out []string
	for _, s := range activeDNSServers() {
		if s.Type != DNSPlain || slices.Contains(dnsServersPredefined, s) {
			continue
		}
		out = append(out, s.IP)
	}
	return out
}

// serverCredsRenewTick is how often a session on our server's credentials looks
// for a slot due for a successor (renewServerCredsAhead). var: tests shrink it.
var serverCredsRenewTick = 30 * time.Second

// renewServerCredsAhead fetches, for every group, the successor of the
// credential our server gave it once that is due (credsDeadlines: 25 minutes
// before its expires_at), instead of when a stream next needs one. Streams hold
// their credential for hours, so the first to need a new one would otherwise be
// the group's streams together, as the relays refuse the old one at its end —
// with the server perhaps empty just then. The streams keep the credential they
// dialled with; the slot holds the successor for their next dial. A failure
// keeps the old one in the slot and retries with a backoff (keepCredsOnFailure).
// Runs until ctx, the session's, ends; fetch is the session's fetchFunc.
func renewServerCredsAhead(ctx context.Context, links []string, fetch fetchFunc) {
	t := time.NewTicker(serverCredsRenewTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for groupID, link := range links {
			if ctx.Err() != nil {
				return
			}
			if credsDueAhead(groupID, link, time.Now()) {
				// Its outcome is in the log: getCredsCached says what it cached or
				// kept, fetchServerCreds why there was nothing.
				getCredsCached(ctx, link, groupID*streamsPerCredValue(), fetch)
			}
		}
	}
}

// credsDueAhead reports whether the group's slot holds a credential for link
// that is due for its successor and still good by the end its source stated. A
// slot with no credential, or one that ended, is its workers' business: they
// fetch on their next dial. A slot whose lock is taken is fetching already.
func credsDueAhead(groupID int, link string, now time.Time) bool {
	cache := getStreamCache(groupID * streamsPerCredValue())
	if !cache.mutex.TryRLock() {
		return false
	}
	defer cache.mutex.RUnlock()
	c := cache.creds
	return c.Username != "" && c.Link == link && !now.Before(c.ExpiresAt) && now.Before(c.ValidUntil)
}
