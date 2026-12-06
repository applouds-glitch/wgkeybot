/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

// TURN credentials as a VK Teams guest (2026-12-06), ahead of every other
// source.
//
// WHY. VK closed anonymous joins to its calls on 2026-12-02 (960/9005), and from
// then on a credential needed a VK account: the user's own (vk_account.go) or
// one of our server's (server_creds.go). VK Teams (myteam) still lets a guest in
// without one: the guest gets a token for OK's call platform, starts a call of
// its own, and OK's answer to that carries a TURN credential for the same relays
// VK Calls hands out (95.163.34.x, 91.231.135.x, 90.156.236.x — weeks of our
// logs). The chain is SpaceNeuroX/proxy-turn-vk-android v1.5.0's (f3ea162,
// 2026-12-05; they read the fields out of another client's libwdtt.so). Checked
// from the Mac on 2026-12-06: guest → call → a credential good for 8 h, UDP
// Allocate on both relays it named.
//
// The user's calls (2026-12-06): it goes first, so that while it works our
// server — its API, its VK accounts — sees no request; and our server is the
// reserve, whatever VK sign-in the phone has: after a Teams failure the same
// fetch goes there, and Teams rests (teamsRest) so that a dead first try
// does not hold up every fetch behind it. The user's own VK account is used
// only when they choose it alone in Settings.
//
// One guest and one call per fetch, that is per credential slot: each guest is
// an OK user of its own, so the allocation quota VK counts per account
// (vkAccountOf) is the slot's alone. The credential's end is the stamp in its
// username (credsDeadlines), and the creds store keeps it across restarts like
// any other, so a reconnect does not register a guest.
//
// Nothing secret reaches the log: tokens, aimsid, session key and join link
// are never printed, and an error names its step and the service's code only.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
)

const (
	teamsAPIBase   = "https://u.myteam.vmailru.net/api/v149"
	teamsWebOrigin = "https://myteam.mail.ru"
	// OK's application key of VK Teams' call client (VK Calls' is another).
	teamsOKAppKey = "CIAPPDKGDIHBABABA"
	// The web client's key for startSession: after "zm" a lowercase L, not a one.
	teamsWimKey     = "ic1zmlWFTdkiTnkL"
	teamsAssertCaps = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"
)

// errTeamsRateLimited: VK Teams or OK said too many requests. Teams then rests
// teamsRateLimitRest at least.
var errTeamsRateLimited = errors.New("rate limited")

var (
	// teamsMintSpacing is the least time between two guest registrations, from
	// any group: a start's groups ask together.
	teamsMintSpacing = time.Second
	// teamsBudget registrations per teamsBudgetWindow at most. Past it the
	// fetch goes to the reserve: a slot whose credentials the relays keep
	// refusing must not register guests one after another.
	teamsBudget       = 20
	teamsBudgetWindow = 10 * time.Minute
	// teamsRest is how long Teams rests after a failure: long enough for the
	// other groups of a start, and the fetches of a rotation burst, to go to
	// our server at once instead of each waiting out a dead Teams (up to 20 s
	// a step). One step, not a growing one (the user's call, 2026-12-06): a
	// group that got our server's credential keeps it for hours, until it is
	// due for a successor, so a longer rest would hardly ever be asked. Another
	// network ends the rest.
	teamsRest = 2 * time.Minute
	// teamsRateLimitRest: after "too many requests" Teams is left alone longer,
	// so as not to stretch the block.
	teamsRateLimitRest = 30 * time.Minute
	// teamsRestSayEvery spaces the line that says a fetch went past a resting
	// Teams: every group of a start comes at once.
	teamsRestSayEvery = 30 * time.Second
)

// teamsGate is what decides whether a fetch asks Teams: the rest after
// failures and the registration budget.
type teamsGate struct {
	sync.Mutex
	lastMint    time.Time   // the latest registration, or the one booked next
	mints       []time.Time // registrations inside teamsBudgetWindow
	restUntil   time.Time
	restNetwork networkStamp // the network the failures were on
	restWhy     string       // what the rest followed, for the log
	saidAt      time.Time
}

var teams teamsGate

// skip says why a fetch now goes past Teams, "" when it asks Teams.
func (g *teamsGate) skip(now time.Time, network networkStamp) string {
	g.Lock()
	defer g.Unlock()
	if now.Before(g.restUntil) && g.restNetwork.same(network) {
		return fmt.Sprintf("resting %v more after %s", g.restUntil.Sub(now).Round(time.Second), g.restWhy)
	}
	kept := g.mints[:0]
	for _, t := range g.mints {
		if now.Sub(t) < teamsBudgetWindow {
			kept = append(kept, t)
		}
	}
	g.mints = kept
	if len(g.mints) >= teamsBudget {
		return fmt.Sprintf("%d guests registered in %v already", len(g.mints), teamsBudgetWindow)
	}
	return ""
}

// book takes the next registration's turn and says how long to wait for it.
func (g *teamsGate) book(now time.Time) time.Duration {
	g.Lock()
	defer g.Unlock()
	at := now
	if next := g.lastMint.Add(teamsMintSpacing); next.After(at) {
		at = next
	}
	g.lastMint = at
	g.mints = append(g.mints, at)
	return at.Sub(now)
}

// note records a fetch's outcome, made on network. A failure while Teams is
// resting already (a fetch that was under way when the rest began) does not
// lengthen the rest, unless it is a rate limit.
func (g *teamsGate) note(err error, network networkStamp, now time.Time) {
	g.Lock()
	defer g.Unlock()
	if err == nil {
		g.restUntil, g.restWhy = time.Time{}, ""
		return
	}
	rest, why := teamsRest, "a failure"
	if errors.Is(err, errTeamsRateLimited) {
		rest, why = teamsRateLimitRest, "a rate limit"
	}
	if now.Before(g.restUntil) && g.restNetwork.same(network) &&
		(rest == teamsRest || !now.Add(rest).After(g.restUntil)) {
		return
	}
	g.restUntil, g.restNetwork, g.restWhy = now.Add(rest), network, why
}

// sayable reports whether the "past Teams" line is due again.
func (g *teamsGate) sayable(now time.Time) bool {
	g.Lock()
	defer g.Unlock()
	if now.Sub(g.saidAt) < teamsRestSayEvery {
		return false
	}
	g.saidAt = now
	return true
}

func (g *teamsGate) reset() {
	g.Lock()
	defer g.Unlock()
	g.lastMint, g.mints = time.Time{}, nil
	g.restUntil, g.restNetwork, g.restWhy, g.saidAt = time.Time{}, networkStamp{}, "", time.Time{}
}

// teamsMint is the chain of one guest; a test replaces it.
var teamsMint = func(ctx context.Context) (string, string, []string, int, error) {
	client, profile, _, err := newVKAPIClient()
	if err != nil {
		return "", "", nil, 0, err
	}
	defer client.CloseIdleConnections()
	return mintTeamsCreds(ctx, newTeamsPost(ctx, client, profile))
}

// teamsFirst is the session's fetch: VK Teams, then reserve — our server
// (reserveName says so, for the log) — when Teams fails, rests, or the debug
// build's `teams=off` is set.
func teamsFirst(reserve fetchFunc, reserveName string) fetchFunc {
	return func(ctx context.Context, link string) (string, string, []string, int, error) {
		if teamsDebugOff() {
			return reserve(ctx, link)
		}
		network := currentNetworkStamp()
		if why := teams.skip(time.Now(), network); why != "" {
			if teams.sayable(time.Now()) {
				turnLog("[VK Teams] %s — %s", why, reserveName)
			}
			return reserve(ctx, link)
		}
		if wait := teams.book(time.Now()); wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return "", "", nil, 0, ctx.Err()
			}
		}
		user, pass, addrs, lifetime, err := teamsMint(ctx)
		if err != nil && ctx.Err() != nil {
			return "", "", nil, 0, ctx.Err()
		}
		teams.note(err, network, time.Now())
		if err == nil {
			noteCredOrigin(user, credOriginTeams)
			turnLog("[VK Teams] credential %s as a guest, %d relay(s)", credsTag(user), len(addrs))
			return user, pass, addrs, lifetime, nil
		}
		turnLog("[VK Teams] %v — %s", err, reserveName)
		return reserve(ctx, link)
	}
}

// teamsPost sends one POST of the chain and returns its JSON.
type teamsPost func(step, endpoint, contentType, body string, headers map[string]string) (map[string]interface{}, error)

// teamsHeaderOrder is the XHR order with the session header of step 3.
var teamsHeaderOrder = append(append([]string(nil), vkXHRHeaderOrder...), "x-teams-aimsid")

// newTeamsPost posts as the web client at myteam.mail.ru would, with the VK
// session's browser identity (vkSessionIdentity) and its protected dial.
func newTeamsPost(ctx context.Context, client interface {
	Do(*fhttp.Request) (*fhttp.Response, error)
}, profile Profile) teamsPost {
	return func(step, endpoint, contentType, body string, headers map[string]string) (map[string]interface{}, error) {
		req, err := fhttp.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("%s: create request: %w", step, withoutRequestURL(err))
		}
		applyBrowserProfileFhttp(req, profile)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", teamsWebOrigin)
		req.Header.Set("Referer", teamsWebOrigin+"/")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Priority", "u=1, i")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header[fhttp.HeaderOrderKey] = teamsHeaderOrder
		req.Header[fhttp.PHeaderOrderKey] = vkPHeaderOrder
		resp, err := client.Do(req)
		if err != nil {
			return nil, transientVKCallsf("%s: %w: %w", step, errVKCallsNoResponse, withoutRequestURL(err))
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == 429 {
			return nil, fmt.Errorf("%s: %w (HTTP 429)", step, errTeamsRateLimited)
		}
		if resp.StatusCode >= 500 {
			return nil, transientVKCallsf("%s: HTTP %d", step, resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, transientVKCallsf("%s: read response: %w", step, err)
		}
		var out map[string]interface{}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("%s: HTTP %d, not JSON", step, resp.StatusCode)
		}
		return out, nil
	}
}

// mintTeamsCreds is the chain: guest → session → call token → OK session → a
// call of the guest's own, whose answer carries turn_server. Returns
// (username, password, relays, lifetimeSecs, error) like every fetchFunc.
func mintTeamsCreds(ctx context.Context, post teamsPost) (string, string, []string, int, error) {
	deviceID := uuid.NewString()
	fail := func(err error) (string, string, []string, int, error) { return "", "", nil, 0, err }
	postJSON := func(step, path string, payload interface{}, headers map[string]string) (map[string]interface{}, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", step, err)
		}
		return post(step, teamsAPIBase+path, "application/json", string(body), headers)
	}
	postForm := func(step, endpoint string, form neturl.Values) (map[string]interface{}, error) {
		return post(step, endpoint, "application/x-www-form-urlencoded", form.Encode(), nil)
	}
	need := func(step string, resp map[string]interface{}, key string) (string, error) {
		if v, ok := teamsFind(resp, key).(string); ok && v != "" {
			return v, nil
		}
		return "", teamsReplyError(step, key, resp)
	}

	// 1. A guest.
	resp, err := postJSON("teams guest", "/rapi/auth/guest", map[string]interface{}{
		"reqId":  fmt.Sprintf("78200-%d", time.Now().Unix()),
		"params": map[string]interface{}{"name": generateName(), "scopes": []string{"calls/probe"}},
	}, nil)
	if err != nil {
		return fail(err)
	}
	guestToken, err := need("teams guest", resp, "token")
	if err != nil {
		return fail(err)
	}
	sn, err := need("teams guest", resp, "sn")
	if err != nil {
		return fail(err)
	}

	// 2. Its session.
	resp, err = postForm("teams startSession", teamsAPIBase+"/wim/aim/startSession", neturl.Values{
		"ts":             {strconv.FormatInt(time.Now().Unix(), 10)},
		"a":              {guestToken},
		"userSn":         {sn},
		"k":              {teamsWimKey},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"deviceId":       {deviceID},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {teamsAssertCaps},
		"events":         {"myInfo,presence,webrtcMsg"},
	})
	if err != nil {
		return fail(err)
	}
	aimsid, err := need("teams startSession", resp, "aimsid")
	if err != nil {
		return fail(err)
	}

	// 3. A token for OK's call platform.
	resp, err = postJSON("teams getAuthToken", "/rapi/okcalls/getAuthToken", map[string]interface{}{
		"reqId":  fmt.Sprintf("10711-%d", time.Now().Unix()),
		"aimsid": aimsid,
	}, map[string]string{"X-Teams-Aimsid": aimsid})
	if err != nil {
		return fail(err)
	}
	authToken, err := need("teams getAuthToken", resp, "token")
	if err != nil {
		return fail(err)
	}
	okEndpoint := vkCallsOKHost
	if base, ok := teamsFind(resp, "apiServer").(string); ok && base != "" {
		if e, err := vkAccountOKEndpoint(base); err == nil {
			okEndpoint = e
		}
	}

	// 4. An OK session as the guest.
	sessionData, _ := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	})
	resp, err = postForm("teams anonymLogin", okEndpoint, neturl.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {teamsOKAppKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	})
	if err != nil {
		return fail(err)
	}
	if err := teamsOKError("teams anonymLogin", resp); err != nil {
		return fail(err)
	}
	sessionKey, err := need("teams anonymLogin", resp, "session_key")
	if err != nil {
		return fail(err)
	}

	// 5. The guest's own call: its answer names the TURN servers.
	resp, err = postForm("teams startConversation", okEndpoint, neturl.Values{
		"method":          {"vchat.startConversation"},
		"application_key": {teamsOKAppKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"anonymToken":     {authToken},
		"conversationId":  {uuid.NewString()},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	})
	if err != nil {
		return fail(err)
	}
	if err := teamsOKError("teams startConversation", resp); err != nil {
		return fail(err)
	}
	user, pass, addrs, lifetime, err := parseVKCallsTurnServer(ctx, resp)
	if err != nil {
		return fail(fmt.Errorf("teams startConversation: %w", err))
	}
	return user, pass, addrs, lifetime, nil
}

// teamsOKError is OK's error in resp, nil without one; a rate limit is told
// apart (errTeamsRateLimited).
func teamsOKError(step string, resp map[string]interface{}) error {
	err := vkCallsOKError(step, resp)
	if err != nil && teamsSaysRateLimit(err.Error()) {
		return fmt.Errorf("%w: %w", errTeamsRateLimited, err)
	}
	return err
}

// teamsReplyError: a reply without the field the next step needs. It names
// codes and texts only — the rest of a reply may hold tokens.
func teamsReplyError(step, key string, resp map[string]interface{}) error {
	var parts []string
	for _, k := range []string{"code", "statusCode", "statusText", "reason", "error_code", "error_msg", "error"} {
		switch v := teamsFind(resp, k).(type) {
		case string:
			if len(v) > 120 {
				v = v[:120]
			}
			parts = append(parts, k+"="+v)
		case float64:
			parts = append(parts, k+"="+strconv.FormatInt(int64(v), 10))
		}
	}
	what := "no error code"
	if len(parts) > 0 {
		what = strings.Join(parts, ", ")
	}
	err := fmt.Errorf("%s: no %s in the reply (%s)", step, key, what)
	if teamsSaysRateLimit(what) {
		return fmt.Errorf("%w: %w", errTeamsRateLimited, err)
	}
	return err
}

func teamsSaysRateLimit(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "rate limit") || strings.Contains(t, "ratelimit") ||
		strings.Contains(t, "too many") || strings.Contains(t, "flood")
}

// teamsFind is the first non-empty value of key in resp, the shallowest first
// and, among values as deep, by the sorted path to them: the replies nest their
// fields (results.token, response.data.aimsid) and may move them.
func teamsFind(resp interface{}, key string) interface{} {
	level := []interface{}{resp}
	for len(level) > 0 {
		var next []interface{}
		for _, node := range level {
			switch v := node.(type) {
			case map[string]interface{}:
				if found, ok := v[key]; ok && found != nil && found != "" {
					return found
				}
				keys := make([]string, 0, len(v))
				for k := range v {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					next = append(next, v[k])
				}
			case []interface{}:
				next = append(next, v...)
			}
		}
		level = next
	}
	return nil
}

// teamsOffFromLines reads `teams=off` in files/ab.txt (teamsDebugOff): a bench
// that needs the reserve source alone.
func teamsOffFromLines(data []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(key) == "teams" && strings.TrimSpace(value) == "off" {
			return true
		}
	}
	return false
}
