/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTeamsPost answers as the live services did on 2026-12-06 and checks that
// each step's token reaches the next.
func fakeTeamsPost(t *testing.T, lastReply string) (teamsPost, *[]string) {
	t.Helper()
	var endpoints []string
	return func(step, endpoint, contentType, body string, headers map[string]string) (map[string]interface{}, error) {
		endpoints = append(endpoints, endpoint)
		form, _ := neturl.ParseQuery(body)
		want := func(what, got, expected string) {
			t.Helper()
			if got != expected {
				t.Errorf("%s: %s = %q, want %q", step, what, got, expected)
			}
		}
		var reply string
		switch {
		case strings.HasSuffix(endpoint, "/rapi/auth/guest"):
			want("content type", contentType, "application/json")
			var payload map[string]interface{}
			_ = json.Unmarshal([]byte(body), &payload)
			if name, _ := teamsFind(payload, "name").(string); name == "" {
				t.Errorf("guest without a name: %s", body)
			}
			reply = `{"status":{"code":20000},"results":{"sn":"x@guest","token":"G"}}`
		case strings.HasSuffix(endpoint, "/wim/aim/startSession"):
			want("a", form.Get("a"), "G")
			want("userSn", form.Get("userSn"), "x@guest")
			want("k", form.Get("k"), teamsWimKey)
			reply = `{"response":{"statusCode":200,"data":{"aimsid":"AIM"}}}`
		case strings.HasSuffix(endpoint, "/rapi/okcalls/getAuthToken"):
			want("X-Teams-Aimsid", headers["X-Teams-Aimsid"], "AIM")
			reply = `{"status":{"code":20000},"results":{"token":"AUTH","apiServer":"https://calls.example"}}`
		case form.Get("method") == "auth.anonymLogin":
			want("application_key", form.Get("application_key"), teamsOKAppKey)
			var data map[string]interface{}
			_ = json.Unmarshal([]byte(form.Get("session_data")), &data)
			if data["auth_token"] != "AUTH" || data["version"] != float64(3) {
				t.Errorf("session_data = %v", data)
			}
			reply = `{"session_key":"SK","external_user_id":"x@guest"}`
		case form.Get("method") == "vchat.startConversation":
			want("session_key", form.Get("session_key"), "SK")
			want("anonymToken", form.Get("anonymToken"), "AUTH")
			want("createJoinLink", form.Get("createJoinLink"), "true")
			reply = lastReply
		default:
			t.Fatalf("unexpected request %s", endpoint)
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(reply), &out); err != nil {
			t.Fatal(err)
		}
		return out, nil
	}, &endpoints
}

func TestMintTeamsCredsWalksTheChain(t *testing.T) {
	post, endpoints := fakeTeamsPost(t, `{"turn_server":{"urls":["turn:192.0.2.1:19302","turn:192.0.2.2:19302?transport=udp"],`+
		`"username":"1893528000:abc","credential":"p"},"join_link":"SECRET"}`)
	user, pass, addrs, _, err := mintTeamsCreds(context.Background(), post)
	if err != nil {
		t.Fatal(err)
	}
	if user != "1893528000:abc" || pass != "p" {
		t.Errorf("credential = %q/%q", user, pass)
	}
	if got := strings.Join(addrs, " "); got != "192.0.2.1:19302 192.0.2.2:19302" {
		t.Errorf("relays = %q", got)
	}
	// OK's steps go where getAuthToken's apiServer says.
	if got := (*endpoints)[3]; got != "https://calls.example/fb.do" {
		t.Errorf("anonymLogin went to %q", got)
	}
}

func TestTeamsErrorsNameCodesNotTokens(t *testing.T) {
	post, _ := fakeTeamsPost(t, `{"error_code":4,"error_msg":"Rate limit reached","secret_token":"LEAK"}`)
	_, _, _, _, err := mintTeamsCreds(context.Background(), post)
	if err == nil || strings.Contains(err.Error(), "LEAK") {
		t.Fatalf("err = %v", err)
	}
	if !errors.Is(err, errTeamsRateLimited) {
		t.Errorf("a rate limit not told apart: %v", err)
	}

	err = teamsReplyError("teams guest", "token", map[string]interface{}{
		"status":  map[string]interface{}{"code": float64(40100), "reason": "bad"},
		"results": map[string]interface{}{"aimsid": "LEAK"},
	})
	if strings.Contains(err.Error(), "LEAK") || !strings.Contains(err.Error(), "code=40100") {
		t.Errorf("err = %v", err)
	}
}

func TestTeamsFindPrefersTheShallowestAndIsStable(t *testing.T) {
	resp := map[string]interface{}{
		"b":       map[string]interface{}{"token": "deep-b"},
		"a":       map[string]interface{}{"token": "deep-a"},
		"results": map[string]interface{}{"x": map[string]interface{}{"token": "deeper"}},
	}
	for i := 0; i < 20; i++ {
		if got := teamsFind(resp, "token"); got != "deep-a" {
			t.Fatalf("got %v", got)
		}
	}
	resp["token"] = "top"
	if got := teamsFind(resp, "token"); got != "top" {
		t.Fatalf("got %v", got)
	}
}

// withTeamsMint replaces the chain for one test and counts its trips.
func withTeamsMint(t *testing.T, fn func() (string, error)) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	prevMint, prevSpacing := teamsMint, teamsMintSpacing
	teams.reset()
	teamsMintSpacing = 0
	teamsMint = func(ctx context.Context) (string, string, []string, int, error) {
		n.Add(1)
		user, err := fn()
		if err != nil {
			return "", "", nil, 0, err
		}
		return user, "p", []string{"192.0.2.1:19302"}, 0, nil
	}
	t.Cleanup(func() {
		teamsMint, teamsMintSpacing = prevMint, prevSpacing
		teams.reset()
	})
	return &n
}

func countingReserve() (fetchFunc, *atomic.Int32) {
	var n atomic.Int32
	return func(context.Context, string) (string, string, []string, int, error) {
		n.Add(1)
		return "reserve:acct", "rp", []string{"192.0.2.9:3478"}, 0, nil
	}, &n
}

// While Teams gives credentials, the chosen source is never asked.
func TestTeamsFirstLeavesTheReserveAlone(t *testing.T) {
	mints := withTeamsMint(t, func() (string, error) { return "1893528000:guest1", nil })
	reserve, asked := countingReserve()
	fetch := teamsFirst(reserve, "reserve")
	for i := 0; i < 3; i++ {
		user, _, _, _, err := fetch(context.Background(), "link")
		if err != nil || user != "1893528000:guest1" {
			t.Fatalf("fetch %d: %q, %v", i, user, err)
		}
	}
	if mints.Load() != 3 || asked.Load() != 0 {
		t.Fatalf("teams %d, reserve %d", mints.Load(), asked.Load())
	}
	if !isTeamsCred("1893528000:guest1") {
		t.Error("a guest's account is not known as Teams")
	}
}

// A failure goes to the reserve at once; while Teams rests every fetch goes
// there without a trip to Teams; another network, or the rest's end, asks
// Teams again.
func TestTeamsFirstFallsBackAndRests(t *testing.T) {
	resetNetworkSwitch(t)
	var fail atomic.Bool
	fail.Store(true)
	mints := withTeamsMint(t, func() (string, error) {
		if fail.Load() {
			return "", errors.New("teams guest: HTTP 403, not JSON")
		}
		return "1893528000:guest2", nil
	})
	reserve, asked := countingReserve()
	fetch := teamsFirst(reserve, "reserve")

	user, _, _, _, err := fetch(context.Background(), "link")
	if err != nil || user != "reserve:acct" || mints.Load() != 1 || asked.Load() != 1 {
		t.Fatalf("first: %q %v, teams %d, reserve %d", user, err, mints.Load(), asked.Load())
	}
	fail.Store(false)
	fetch(context.Background(), "link")
	if mints.Load() != 1 || asked.Load() != 2 {
		t.Fatalf("resting: teams %d, reserve %d", mints.Load(), asked.Load())
	}

	networkSwitch.Lock()
	networkSwitch.current = switchNetB
	networkSwitch.Unlock()
	user, _, _, _, _ = fetch(context.Background(), "link")
	if user != "1893528000:guest2" || mints.Load() != 2 || asked.Load() != 2 {
		t.Fatalf("another network: %q, teams %d, reserve %d", user, mints.Load(), asked.Load())
	}
}

// A stop during the Teams trip is the stop's, not a reason for the reserve.
func TestTeamsFirstStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	withTeamsMint(t, func() (string, error) {
		cancel()
		return "", context.Canceled
	})
	reserve, asked := countingReserve()
	if _, _, _, _, err := teamsFirst(reserve, "reserve")(ctx, "link"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if asked.Load() != 0 {
		t.Fatal("the reserve was asked after a stop")
	}
	if why := teams.skip(time.Now(), currentNetworkStamp()); why != "" {
		t.Fatalf("a stop made Teams rest: %s", why)
	}
}

func TestTeamsGateRestsTwoMinutes(t *testing.T) {
	var g teamsGate
	net1, net2 := networkStamp{current: 1}, networkStamp{current: 2}
	now := time.Unix(1_900_000_000, 0)
	fail := errors.New("x")

	g.note(fail, net1, now)
	if g.skip(now.Add(time.Minute), net1) == "" {
		t.Fatal("not resting after a failure")
	}
	if g.skip(now.Add(time.Minute), net2) != "" {
		t.Fatal("resting on another network")
	}
	// A second group's failure inside the rest does not lengthen it.
	g.note(fail, net1, now.Add(time.Second))
	if g.skip(now.Add(teamsRest+time.Millisecond), net1) != "" {
		t.Fatal("the rest grew from a failure inside it")
	}
	// Failures in a row rest the same 2 minutes each: no growing steps.
	for i := 1; i <= 5; i++ {
		at := now.Add(time.Duration(i) * time.Hour)
		g.note(fail, net1, at)
		if g.restUntil != at.Add(teamsRest) {
			t.Fatalf("failure %d rests until %v, want %v", i, g.restUntil, at.Add(teamsRest))
		}
	}
	g.note(nil, net1, now.Add(5*time.Hour+time.Minute))
	if g.skip(now.Add(5*time.Hour+time.Minute), net1) != "" {
		t.Fatal("a success did not end the rest")
	}

	// A rate limit rests longer, also when it comes inside a short rest.
	g.note(fail, net1, now)
	g.note(errTeamsRateLimited, net1, now.Add(time.Second))
	if g.restUntil != now.Add(time.Second+teamsRateLimitRest) {
		t.Fatalf("rate limit rests until %v", g.restUntil)
	}
}

func TestTeamsGateBudgetAndSpacing(t *testing.T) {
	var g teamsGate
	now := time.Unix(1_900_000_000, 0)
	net := networkStamp{current: 1}
	if w := g.book(now); w != 0 {
		t.Fatalf("first waits %v", w)
	}
	if w := g.book(now); w != teamsMintSpacing {
		t.Fatalf("second waits %v", w)
	}
	if w := g.book(now); w != 2*teamsMintSpacing {
		t.Fatalf("third waits %v", w)
	}
	for len(g.mints) < teamsBudget {
		g.book(now)
	}
	if g.skip(now.Add(time.Minute), net) == "" {
		t.Fatal("budget spent, still asking Teams")
	}
	if g.skip(now.Add(teamsBudgetWindow+time.Hour), net) != "" {
		t.Fatal("the budget did not come back")
	}
}

// On our server's source a 486 keeps the server's credential (its quota frees
// itself) but rotates a Teams guest's: another guest costs nothing.
func TestTeamsCredRotatesOnOurOwnQuota(t *testing.T) {
	resetAllocationBook(t)
	withCredsSource(t, "server")
	user := "1893528000:guest486"
	noteCredOrigin(user, credOriginTeams)
	t.Cleanup(func() { noteCredOrigin(user, credOriginVK) })
	trackAllocation(&countingConn{}, user, orphanRelay1)
	if _, keep := keepServerCredsOnQuota(quota486(), user, []string{orphanRelay1}, time.Now()); keep {
		t.Fatal("a Teams guest's credential was kept on a 486")
	}
}

func TestTeamsOffFromLines(t *testing.T) {
	for in, want := range map[string]bool{
		"teams=off":               true,
		"streams=8\n teams = off": true,
		"teams=on":                false,
		"api=mirror":              false,
		"":                        false,
	} {
		if got := teamsOffFromLines([]byte(in)); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

// TestTeamsLive walks the real chain once: one guest, one call. TEAMS_LIVE=1.
func TestTeamsLive(t *testing.T) {
	if os.Getenv("TEAMS_LIVE") == "" {
		t.Skip("TEAMS_LIVE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	user, pass, addrs, lifetime, err := teamsMint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	until, ok := credentialExpiryFromUsername(user)
	t.Logf("credential %s (%d chars of password), relays %v, api lifetime %ds, stamp ends in %v",
		credsTag(user), len(pass), addrs, lifetime, time.Until(until).Round(time.Minute))
	if !ok || time.Until(until) < time.Hour {
		t.Errorf("unexpected end stamp: ok=%v in %v", ok, time.Until(until))
	}
}

// The Teams mode takes our server as its reserve, a VK sign-in or not; the
// config's extras stay in it, while our server's credential goes without them
// (worker_group.go, cred_origin.go).
func TestTeamsModeReserveAndExtras(t *testing.T) {
	prevSrc, prevCookie := credsSource.Load(), vkAccountCookieHeader()
	t.Cleanup(func() {
		credsSource.Store(prevSrc)
		setVKAccountCookie(prevCookie)
	})
	const value = "95.163.34.149, 95.163.34.180"

	setVKAccountCookie("")
	setCredsSource("teams", "tok", "2.9.0")
	if credsSourceMode() != credsModeTeams {
		t.Fatalf("mode %q", credsSourceMode())
	}
	if src, ok := serverCredsSource(); !ok || src.token != "tok" {
		t.Fatal("Teams without a sign-in: our server is not the reserve")
	}
	if got := startExtraRelays(value); len(got) != 2 {
		t.Fatalf("Teams mode dropped the extras: %v", got)
	}

	setVKAccountCookie("remixsid=x")
	if _, ok := serverCredsSource(); !ok {
		t.Fatal("Teams with a sign-in: our server is not the reserve")
	}

	setCredsSource("server", "tok", "2.9.0")
	if startExtraRelays(value) != nil {
		t.Fatal("server mode kept the extras")
	}
	setCredsSource("whatever", "", "")
	if credsSourceMode() != credsModeVK {
		t.Fatalf("unknown source read as %q", credsSourceMode())
	}
}

// The origin survives the creds store, and a file from before it reads our
// server's credentials back as the server's.
func TestCredOriginRoundTripsThroughTheStore(t *testing.T) {
	now := time.Now()
	stamp := strconv.FormatInt(now.Add(8*time.Hour).Unix(), 10)
	slots := map[int]TurnCredentials{
		0: {Username: stamp + ":g", Password: "p", ServerAddrs: []string{"192.0.2.1:19302"}, ExpiresAt: now.Add(time.Hour), FetchedAt: now, Link: "a", Origin: credOriginTeams},
		1: {Username: stamp + ":s", Password: "p", ServerAddrs: []string{"192.0.2.2:19302"}, ExpiresAt: now.Add(time.Hour), FetchedAt: now, Link: "b", Origin: credOriginServer},
		2: {Username: stamp + ":v", Password: "p", ServerAddrs: []string{"192.0.2.3:19302"}, ExpiresAt: now.Add(time.Hour), FetchedAt: now, Link: "c"},
	}
	key := teamsCredsKeyPrefix + serverCredsKey("tok")
	raw, err := encodeTurnCreds("m", key, slots, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeTurnCreds(raw, "m", key, now)
	if err != nil {
		t.Fatal(err)
	}
	for slot, want := range []string{credOriginTeams, credOriginServer, credOriginVK} {
		if got[slot].Origin != want {
			t.Errorf("slot %d: origin %q, want %q", slot, got[slot].Origin, want)
		}
	}

	// Before "origin": a server key held our server's credentials only.
	old := strings.ReplaceAll(string(raw), `,"origin":"teams"`, "")
	old = strings.ReplaceAll(old, `,"origin":"server"`, "")
	old = strings.ReplaceAll(old, key, serverCredsKey("tok"))
	got, err = decodeTurnCreds([]byte(old), "m", serverCredsKey("tok"), now)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Origin != credOriginServer || got[2].Origin != credOriginServer {
		t.Errorf("an old server file read back as %q/%q", got[0].Origin, got[2].Origin)
	}
	if accountChange(serverCredsKey("tok"), key) == accountChange("", "x") {
		t.Error("a change of mode reads as a sign-in")
	}
}
