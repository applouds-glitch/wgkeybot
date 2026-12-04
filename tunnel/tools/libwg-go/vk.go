/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	neturl "net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
	tlsclient "github.com/kiper292/tls-client"
)

// VKCredentials stores VK API client credentials
type VKCredentials struct {
	ClientID     string
	ClientSecret string
}

// Predefined list of VK credentials, rotated round-robin so one app's
// rate-limit/rejection doesn't poison every fetch (fallback still tries the rest).
var vkCredentialsList = []VKCredentials{
	{ClientID: "6287487", ClientSecret: "QbYic1K3lEV5kTGiqlq2"}, // VK_WEB_APP_ID
	{ClientID: "8202606", ClientSecret: "lMRsTiMCyPnp5vfoldmn"}, // VK app rotation fallback
}

// vkCredRotation round-robins the starting credential across fetchVkCreds calls.
var vkCredRotation atomic.Uint64

// vkRequestMu serializes VK API requests and enforces inter-request spacing to
// avoid flood control. vkSemaphore (worker_group.go) bounds concurrency; the
// time-based gap below spaces sequential requests from different slots.
var vkRequestMu sync.Mutex
var globalLastVkFetchTime time.Time

// globalCaptchaLockout blocks all VK credential fetches until this Unix time
// when repeated captcha attempts fail. Prevents hammering VK when the captcha is
// genuinely unsolvable — the next fetch will get a clean error immediately
// instead of going through the full token chain just to hit captcha again.
var globalCaptchaLockout atomic.Int64

// captchaLockoutStreak counts consecutive unsolved captchas since the last
// successful credential fetch. It drives the lockout duration: a flat 60s window
// meant an unsolvable captcha re-opened the whole solve ladder — up to a
// full-screen dialog — every ~1.5 minutes for as long as the tunnel was up.
var captchaLockoutStreak atomic.Int64

const (
	captchaLockoutBase = 60 * time.Second
	captchaLockoutMax  = 10 * time.Minute
)

// errCaptchaUnsolved is returned when the whole solve ladder (HTTP auto → slider
// POC → invisible WebView → visible dialog) ran and failed. errCaptchaLockout is
// returned when a fetch was refused up-front because such a failure happened
// recently. Workers treat them differently: only the former is evidence that the
// captcha itself is unsolvable, so only it counts toward giving up. Both messages
// still contain "CAPTCHA_WAIT_REQUIRED" for the substring checks in turn-client.go.
var (
	errCaptchaUnsolved = errors.New("CAPTCHA_WAIT_REQUIRED")
	errCaptchaLockout  = errors.New("CAPTCHA_WAIT_REQUIRED: global lockout active")
)

// errCallRequiresAuth marks a call that refuses anonymous joins (VK error 9005).
// Terminal for a worker; the startup path matches it by substring and returns -2.
var errCallRequiresAuth = errors.New("CALL_REQUIRES_AUTH")

// bumpCaptchaLockout records one unsolved captcha and arms the global lockout
// with an exponentially growing window (60s, 2m, 4m, 8m, capped at 10m).
// Returns the window it armed, for logging.
func bumpCaptchaLockout() time.Duration {
	n := captchaLockoutStreak.Add(1)
	shift := min(n-1, 4)
	d := captchaLockoutBase << uint(shift)
	if d > captchaLockoutMax {
		d = captchaLockoutMax
	}
	globalCaptchaLockout.Store(time.Now().Add(d).Unix())
	// Every path that arms the lockout has just run a whole solve ladder without
	// getting a token out of VK. Whatever else is wrong, the device identity we
	// presented did not get through, so it is retired here rather than at each of
	// the four call sites — the next captcha starts from a fresh one.
	burnCaptchaPersona("solve ladder exhausted")
	return d
}

// resetCaptchaLockout clears the lockout and its streak. Called whenever
// credentials are obtained (the captcha gate is demonstrably passable again) and
// on a fresh tunnel start.
func resetCaptchaLockout() {
	captchaLockoutStreak.Store(0)
	globalCaptchaLockout.Store(0)
}

// captchaFailureStreak reports how many captcha solve ladders have failed in a
// row since the last successful credential fetch. Session-wide on purpose: the
// ladder is serialised globally (one captcha at a time), so the workers take
// turns running it, and a per-worker count would need N times as many failures —
// and N times as many dialogs — to conclude the obvious.
func captchaFailureStreak() int {
	return int(captchaLockoutStreak.Load())
}

// captchaLockoutRemaining reports how long the global lockout still blocks
// fetches, or 0 if it is not armed. Workers sleep this out instead of retrying
// on a fixed cadence that the lockout would only reject again.
func captchaLockoutRemaining() time.Duration {
	ts := globalCaptchaLockout.Load()
	if ts <= 0 {
		return 0
	}
	d := time.Until(time.Unix(ts, 0))
	if d < 0 {
		return 0
	}
	return d
}

// captchaTokenCaches stores per-link WebView-solved success_tokens.
// Each VK link has its own entry because a success_token is bound to
// that link's captcha session and cannot be shared across links.
type captchaTokenEntry struct {
	mu    sync.Mutex
	token string
	uses  int
}

var captchaTokenCaches = struct {
	mu sync.Mutex
	m  map[string]*captchaTokenEntry
}{m: make(map[string]*captchaTokenEntry)}

func getCaptchaEntry(link string) *captchaTokenEntry {
	captchaTokenCaches.mu.Lock()
	defer captchaTokenCaches.mu.Unlock()
	e, ok := captchaTokenCaches.m[link]
	if !ok {
		e = &captchaTokenEntry{}
		captchaTokenCaches.m[link] = e
	}
	return e
}

func pushCaptchaToken(link, token string, maxUses int) {
	e := getCaptchaEntry(link)
	e.mu.Lock()
	e.token = token
	e.uses = maxUses
	e.mu.Unlock()
	turnLog("[Captcha] success_token cached, up to %d uses", maxUses)
}

func popCaptchaToken(link string) string {
	e := getCaptchaEntry(link)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token == "" || e.uses <= 0 {
		return ""
	}
	e.uses--
	turnLog("[Captcha] Using cached success_token (%d uses left)", e.uses)
	return e.token
}

func invalidateCaptchaToken(link string) {
	e := getCaptchaEntry(link)
	e.mu.Lock()
	e.token = ""
	e.uses = 0
	e.mu.Unlock()
	turnLog("[Captcha] Cached success_token invalidated")
}

type captchaSolveMode int

const (
	captchaSolveModeAuto captchaSolveMode = iota
	captchaSolveModeSliderPOC
	captchaSolveModeManual
	captchaSolveModeManualVisible
)

// captchaSliderSentinel is returned by the Kotlin captcha handler (see
// CAPTCHA_SLIDER_SENTINEL in Application.kt) when the invisible WebView
// positively identified a slider captcha. It signals "not a token — run the
// slider POC". Must stay byte-for-byte in sync with the Kotlin constant.
const captchaSliderSentinel = "__WGK_SLIDER_DETECTED__"

// maxTokenChainRounds bounds the getAnonymousToken request loop. Normal traffic
// needs 1 round (no captcha) or 2-4 (captcha solved, resubmit); the error-10
// path adds at most 3 more. Anything beyond that is a loop that is not
// converging, and every extra round costs a captcha solve attempt.
const maxTokenChainRounds = 10

// captchaSolveModeForAttempt returns the next captcha solve mode for a given attempt.
// Order: HTTP auto → invisible WebView → visible WebView dialog.
// captchaSolveModeSliderPOC is intentionally NOT in this list — it is invoked
// dynamically only when the HTTP solver returns errSliderDetected.
func captchaSolveModeForAttempt(attempt int, manualCaptcha bool, enableSliderPOC bool) (captchaSolveMode, bool) {
	var modes []captchaSolveMode
	modes = append(modes, captchaSolveModeAuto)
	if manualCaptcha {
		modes = append(modes, captchaSolveModeManual)
	}
	if manualCaptcha {
		modes = append(modes, captchaSolveModeManualVisible)
	}
	if attempt < len(modes) {
		return modes[attempt], true
	}
	return 0, false
}

func captchaSolveModeLabel(mode captchaSolveMode) string {
	switch mode {
	case captchaSolveModeAuto:
		return "auto captcha"
	case captchaSolveModeSliderPOC:
		return "auto captcha slider POC"
	case captchaSolveModeManual:
		return "manual captcha"
	case captchaSolveModeManualVisible:
		return "manual captcha (visible dialog)"
	default:
		return "captcha"
	}
}

// vkDelayRandom sleeps for a random duration between minMs and maxMs to avoid bot detection
func vkDelayRandom(minMs, maxMs int) {
	ms := minMs + rand.Intn(maxMs-minMs+1)
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

func getCustomNetDialer() net.Dialer {
	return net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
		// Strict, unless the dial is the link check's (withProtectIfService).
		ControlContext: protectControlContext,
	}
}

// Custom dial context that resolves domains via DNS cache and tries every
// address of the answer — see vk_dial.go.
func getCustomDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return vkDialCounting(nil)(ctx, network, addr)
}

// vkDialCounting is getCustomDialContext for one VK client: remembered, when
// set, counts the connections it made on addresses from memory
// (vk_host_memory.go), which only that client's flow reads.
func vkDialCounting(remembered *atomic.Uint64) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := getCustomNetDialer()
		conn, err := dialVKHostCounting(ctx, hostCache, network, addr, dialer.DialContext, remembered)
		if err != nil {
			return nil, err
		}
		return guardHandshake(conn, vkHandshakeTimeout), nil
	}
}

// vkLegacyFirstHost is the first host the legacy chain asks (get_anonym_token).
const vkLegacyFirstHost = "login.vk.ru"

// vkLegacyHostCheckTimeout bounds vkLegacyHostResolves: one walk of the resolver
// list, which with every server silent takes ~5s.
const vkLegacyHostCheckTimeout = 10 * time.Second

// vkLegacyHostResolves settles an own-network failure of the VK Calls flow before
// the legacy chain is written off. Silence from every resolver about one name
// need not be the network: a whitelist resolver may drop queries for
// internal.api.vk.ru and still answer for login.vk.ru, and then the legacy chain
// is the only way in. If the legacy host resolves now, the chain goes ahead
// exactly as it did before own-network failures were told apart; if it does not,
// the chain could only fail on the same DNS — or get through if DNS returned
// halfway, by the path with the captcha. Asked afresh, never answered from the
// cache (DnsCache.Refresh): the cache keeps login.vk.ru for as long as the
// network lasts, and an answer from before the resolvers went silent passed for
// a resolver that answers now — the chain went out, captcha and all, over a
// DNS that answered nobody (audit 2026-10-16). A success lands in hostCache,
// so the chain's first dial does not ask again.
func vkLegacyHostResolves(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, vkLegacyHostCheckTimeout)
	defer cancel()
	_, err := hostCache.Refresh(ctx, vkLegacyFirstHost)
	return err == nil
}

// fetchVkCreds performs the actual VK/OK API calls to fetch credentials.
// Returns (username, password, serverAddrs, lifetimeSecs, error).
func fetchVkCreds(ctx context.Context, link string) (string, string, []string, int, error) {
	// One identity for the whole session, see newVKAPIClient (vk_link_check.go):
	// the link check goes to VK through the same client.
	client, profile, chromeMajor, err := newVKAPIClient()
	if err != nil {
		return "", "", nil, 0, err
	}
	defer client.CloseIdleConnections()

	turnLog("[VK Auth] Session identity: Chrome/%d (ClientHello + UA)", chromeMajor)
	return fetchVkCredsVia(ctx, link, client, profile)
}

// fetchVkCredsVia is fetchVkCreds on a client it is given: the order of the
// paths, which a test drives with a scripted client.
func fetchVkCredsVia(ctx context.Context, link string, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {
	// Primary path: VK Calls anonymous flow — no captcha. The legacy captcha
	// chain below stays as insurance for when this flow breaks (VK changes the
	// messages.* endpoints, or a captcha gate appears even here).
	if user, pass, addr, lifetime, vkErr := getVKCredsViaVKCalls(ctx, link, client, profile); vkErr == nil {
		turnLog("[VK Auth] Success via VK Calls anonymous flow (no captcha)")
		resetCaptchaLockout()
		return user, pass, addr, lifetime, nil
	} else if ctx.Err() != nil {
		// Stopped mid-flow: the failure is the cancellation's. Below, it read as
		// a VK Calls failure like any other — "falling back to legacy captcha
		// path" on every stop during a fetch (field log 23.10) — and the legacy
		// chain was entered only to fail on the same cancellation.
		return "", "", nil, 0, ctx.Err()
	} else if isCallUnavailable(vkErr) {
		// Dead/deleted call or invalid join link. The legacy captcha chain below
		// would burn credentials and prompt the user for a captcha that can never
		// resolve a call that no longer exists — surface as terminal instead.
		turnLog("[VK Auth] VK Calls: call unavailable (%v) — not falling back to legacy", vkErr)
		return "", "", nil, 0, vkErr
	} else if errors.Is(vkErr, errCallRequiresAuth) {
		// Anonymous joins refused (960, every call since 2026-12-02). The legacy
		// chain answers the same with 9005 after ~7 s of tokens and a pause, so
		// it is not asked: the signed-in VK account is, if the user has one.
		cookie := vkAccountCookieHeader()
		if cookie == "" {
			turnLog("[VK Auth] VK Calls: anonymous joins refused (%v), no VK account signed in", vkErr)
			return "", "", nil, 0, vkErr
		}
		turnLog("[VK Auth] VK Calls: anonymous joins refused — joining as the signed-in VK account")
		// As the browser the user signed in with, not the session's persona
		// (vkAccountIdentity).
		accClient, accProfile := client, profile
		if c, p, major, err := newVKAccountClient(vkDialCounting, vkAccountUserAgentValue()); err != nil {
			turnLog("[VK Account] identity: %v — the session's serves", err)
		} else if c != nil {
			defer c.CloseIdleConnections()
			accClient, accProfile = c, p
			turnLog("[VK Account] identity: the sign-in browser, Chrome/%d (ClientHello + UA #%s)", major, vkUserAgentTag(p.UserAgent))
		} else {
			turnLog("[VK Account] identity: no sign-in browser named — the session's serves")
		}
		user, pass, addr, lifetime, err := getVKCredsViaAccount(ctx, link, cookie, accClient, accProfile)
		if err != nil {
			if ctx.Err() != nil {
				return "", "", nil, 0, ctx.Err()
			}
			turnLog("[VK Auth] VK account: %v", err)
			return "", "", nil, 0, err
		}
		turnLog("[VK Auth] Success via the signed-in VK account")
		return user, pass, addr, lifetime, nil
	} else if isVKCallsOwnNetwork(vkErr) && !vkLegacyHostResolves(ctx) {
		// The legacy chain would go out over the same dead network; see
		// errVKCallsOwnNetwork. The caller retries the whole fetch later.
		turnLog("[VK Auth] VK Calls flow failed (%v) — not falling back to legacy: %s does not resolve either", vkErr, vkLegacyFirstHost)
		return "", "", nil, 0, vkErr
	} else if isVKCallsOwnNetwork(vkErr) {
		turnLog("[VK Auth] VK Calls flow failed (%v), but %s resolves — falling back to legacy captcha path", vkErr, vkLegacyFirstHost)
	} else {
		turnLog("[VK Auth] VK Calls flow failed (%v) — falling back to legacy captcha path", vkErr)
	}
	return vkLegacyChain(ctx, link, client, profile)
}

// vkLegacyChain is fetchVkCredsLegacy; a test replaces it to see whether
// fetchVkCreds reaches the legacy chain at all.
var vkLegacyChain = fetchVkCredsLegacy

// fetchVkCredsLegacy is the captcha-gated fallback: the token chain through
// login.vk.ru and api.vk.ru, rotating the VK app credentials.
func fetchVkCredsLegacy(ctx context.Context, link string, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {
	// Global captcha lockout guards only the legacy path: if repeated captcha
	// attempts failed recently, bail instead of running the full token chain
	// just to hit captcha again. Self-clearing, and the window grows with each
	// consecutive failure (60s → 10m) so an unsolvable captcha stops re-opening
	// the solve ladder — dialog included — every minute and a half.
	if remaining := captchaLockoutRemaining(); remaining > 0 {
		return "", "", nil, 0, fmt.Errorf("%w (%v left)", errCaptchaLockout, remaining.Round(time.Second))
	}

	var lastErr error
	start := int(vkCredRotation.Add(1) - 1)
	for i := 0; i < len(vkCredentialsList); i++ {
		creds := vkCredentialsList[(start+i)%len(vkCredentialsList)]
		// Inter-request gap (3-6s): enforces a minimum spacing between the
		// END of one getTokenChain and the START of the next, even when
		// different credential slots race via vkSemaphore(2). The mutex is
		// held only around the gap calculation and the timestamp update
		// — getTokenChain itself runs unlocked, so a blocking WebView
		// captcha in one goroutine never stalls another group's fetches.
		vkRequestMu.Lock()
		for !globalLastVkFetchTime.IsZero() {
			minGap := 3*time.Second + time.Duration(rand.Intn(3000))*time.Millisecond
			wait := time.Until(globalLastVkFetchTime.Add(minGap))
			if wait <= 0 {
				break
			}
			vkRequestMu.Unlock()
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return "", "", nil, 0, ctx.Err()
			}
			vkRequestMu.Lock()
		}
		vkRequestMu.Unlock()

		user, pass, addr, lifetime, err := getTokenChain(ctx, link, creds, client, profile)

		vkRequestMu.Lock()
		globalLastVkFetchTime = time.Now()
		vkRequestMu.Unlock()
		if err == nil {
			resetCaptchaLockout()
			return user, pass, addr, lifetime, nil
		}
		if isCallUnavailable(err) {
			// The call itself is gone — rotating to another credential slot would
			// hit the same dead call. Stop and surface as terminal.
			turnLog("[VK Auth] Legacy: call unavailable (%v) — not rotating credentials", err)
			return "", "", nil, 0, err
		}
		if errors.Is(err, errCaptchaUnsolved) {
			// The captcha gate is tied to this client/session, not to the VK app
			// credential, so the next slot would open the very same solve ladder —
			// a second full-screen dialog inside one fetch, and a second bump of the
			// lockout. Surface it and let the worker's backoff do the waiting.
			turnLog("[VK Auth] Legacy: captcha unsolved — not rotating credentials")
			return "", "", nil, 0, err
		}
		lastErr = err
		if strings.Contains(err.Error(), "error_code:29") || strings.Contains(err.Error(), "Rate limit") {
			turnLog("[VK Auth] Rate limit detected, trying next credentials...")
		}
	}
	return "", "", nil, 0, fmt.Errorf("all VK credentials failed: %w", lastErr)
}

// VK errors may echo request_params containing tokens and client secrets.
// Keep the error_code spelling used by the rate-limit check in fetchVkCreds.
func vkAPIErrorDescription(errObj map[string]interface{}) string {
	code, _ := errObj["error_code"].(float64)
	message, _ := errObj["error_msg"].(string)
	return fmt.Sprintf("error_code:%d error_msg:%s", int(code), message)
}

// getTokenChain performs the VK/OK API token chain with given credentials.
// Returns (username, password, serverAddrs, lifetimeSecs, error).
func getTokenChain(ctx context.Context, link string, creds VKCredentials, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {

	doRequest := func(data string, url string) (resp map[string]interface{}, err error) {
		parsedURL, err := neturl.Parse(url)
		if err != nil {
			return nil, fmt.Errorf("parse request URL: %w", err)
		}
		domain := parsedURL.Hostname()

		req, err := fhttp.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer([]byte(data)))
		if err != nil {
			return nil, err
		}

		req.Host = domain
		applyBrowserProfileFhttp(req, profile)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Origin", "https://vk.ru")
		req.Header.Set("Referer", "https://vk.ru/")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Priority", "u=1, i")
		// Same transport as the captcha phase (vk_captcha.go): this is the chain
		// that makes VK decide whether to demand a captcha at all, and the one
		// that submits the success_token afterwards. Leaving it on fhttp's
		// default header order meant the two phases of one session presented two
		// different browsers.
		req.Header[fhttp.HeaderOrderKey] = vkXHRHeaderOrder
		req.Header[fhttp.PHeaderOrderKey] = vkPHeaderOrder

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() {
			if closeErr := httpResp.Body.Close(); closeErr != nil {
				turnLog("close response body: %s", closeErr)
			}
		}()

		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			return nil, err
		}

		err = json.Unmarshal(body, &resp)
		if err != nil {
			return nil, err
		}
		return resp, nil
	}

	// refreshAnonymToken fetches a fresh token1. Used during error 10 retries
	// when the original token may have expired during captcha solving.
	refreshAnonymToken := func() (string, error) {
		data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s", creds.ClientID, creds.ClientSecret, creds.ClientID)
		resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
		if err != nil {
			return "", err
		}
		if errMsg, ok := resp["error"].(map[string]interface{}); ok {
			return "", fmt.Errorf("VK API error: %s", vkAPIErrorDescription(errMsg))
		}
		dataRaw, ok := resp["data"]
		if !ok {
			return "", fmt.Errorf("'data' not found in response")
		}
		dataMap, ok := dataRaw.(map[string]interface{})
		if !ok || dataMap == nil {
			return "", fmt.Errorf("invalid response structure (keys=%s)", responseKeys(resp))
		}
		token, ok := dataMap["access_token"]
		if !ok {
			return "", fmt.Errorf("access_token not found")
		}
		tokenStr, ok := token.(string)
		if !ok {
			return "", fmt.Errorf("access_token is not a string: %T", token)
		}
		return tokenStr, nil
	}

	name := generateName()
	escapedName := neturl.QueryEscape(name)

	// Token 1
	// Keep token_type=messages: VK's scopes variant of get_anonym_token mints an
	// OAuth-only token that getAnonymousToken rejects with anonym_token.not_found.
	// Only the host moved to vk.com, not the params.
	data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s", creds.ClientID, creds.ClientSecret, creds.ClientID)
	resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
	if err != nil {
		turnLog("[VK Auth] Token 1 request failed: %v", err)
		return "", "", nil, 0, err
	}
	if errMsg, ok := resp["error"].(map[string]interface{}); ok {
		turnLog("[VK Auth] Token 1 VK API error: %s", vkAPIErrorDescription(errMsg))
		return "", "", nil, 0, fmt.Errorf("VK API error (token1): %s", vkAPIErrorDescription(errMsg))
	}
	dataRaw, ok := resp["data"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("invalid response structure for token1: 'data' not found")
	}
	dataMap, ok := dataRaw.(map[string]interface{})
	if !ok || dataMap == nil {
		return "", "", nil, 0, fmt.Errorf("invalid response structure for token1 (keys=%s)", responseKeys(resp))
	}
	token1Raw, ok := dataMap["access_token"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("token1 not found in response (keys=%s)", responseKeys(resp))
	}
	token1, ok := token1Raw.(string)
	if !ok {
		return "", "", nil, 0, fmt.Errorf("token1 is not a string: %T", token1Raw)
	}
	turnLog("[VK Auth] Token 1 (anonym_token) received")

	vkDelayRandom(100, 150)

	// getCallPreview — имитация поведения VK-клиента перед запросом токена звонка
	data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&fields=photo_200&access_token=%s", link, token1)
	_, err = doRequest(data, fmt.Sprintf("https://api.vk.ru/method/calls.getCallPreview?v=5.282&client_id=%s", creds.ClientID))
	if err != nil {
		turnLog("[VK Auth] getCallPreview warning: %v", err)
	}

	vkDelayRandom(200, 400)

	// Token 2
	data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&name=%s&access_token=%s", link, escapedName, token1)
	urlAddr := fmt.Sprintf("https://api.vk.ru/method/calls.getAnonymousToken?v=5.282&client_id=%s", creds.ClientID)

	manualCaptcha := true
	autoCaptchaSliderPOC := true
	streamID := 0
	// Set to true when slider POC fails on a slider-confirmed captcha. In that
	// case the invisible WebView (captchaSolveModeManual) can't help either,
	// so we skip it and jump straight to the visible dialog.
	sliderEscalationFailed := false

	// Pre-send a cached success_token if one exists. VK may honour it and skip
	// the captcha challenge entirely. If VK still returns error 14, we invalidate
	// the cache and fall through to the normal flow:
	//   HTTP auto → (slider POC if slider advertised) → invisible WebView → visible dialog
	// If the slider POC fails on a slider-confirmed captcha, the invisible WebView
	// is skipped and we jump straight to the visible dialog.
	baseData := data
	cachedSuccessToken := popCaptchaToken(link)
	if cachedSuccessToken != "" {
		data = baseData + "&success_token=" + neturl.QueryEscape(cachedSuccessToken)
	}

	var token2 string
	var retryErr10 int
	captchaSolveAttempt := 0 // tracks solve attempts for the current captcha (resets after success)
	for attempt := 0; ; attempt++ {
		// Hard bound on the round trip count. Every path that keeps the loop alive
		// (a solved captcha, an error-10 retry) resets some counter of its own, so
		// without this the loop has no terminating condition at all — a single
		// fetch could re-run the solve ladder, WebView included, indefinitely.
		if attempt >= maxTokenChainRounds {
			window := bumpCaptchaLockout()
			turnLog("[STREAM %d] [Captcha] Giving up after %d token-chain rounds — lockout %v", streamID, attempt, window)
			return "", "", nil, 0, errCaptchaUnsolved
		}
		resp, err = doRequest(data, urlAddr)
		if err != nil {
			return "", "", nil, 0, err
		}

		if errObj, hasErr := resp["error"].(map[string]interface{}); hasErr {
			captchaErr := ParseVkCaptchaError(errObj)
			if captchaErr != nil {
				turnLog("[STREAM %d] [Captcha] VK error parsed: code=%d has_redirect_uri=%t has_session_token=%t has_captcha_sid=%t",
					streamID, captchaErr.ErrorCode,
					captchaErr.RedirectURI != "", captchaErr.SessionToken != "", captchaErr.CaptchaSid != "")
			} else if errCode, ok := errObj["error_code"].(float64); ok {
				turnLog("[STREAM %d] VK API error %d (not a parseable captcha): %s", streamID, int(errCode), vkAPIErrorDescription(errObj))
			}
			if errCode, ok := errObj["error_code"].(float64); ok && int(errCode) == 9005 {
				return "", "", nil, 0, errCallRequiresAuth
			}
			// Other 9xxx call-domain errors on getAnonymousToken mean the call is
			// gone (ended/deleted) or the join link is invalid — terminal, no
			// captcha or credential rotation recovers it. 9005 above is the one
			// exception (needs a logged-in account, handled distinctly).
			if errCode, ok := errObj["error_code"].(float64); ok {
				if c := int(errCode); c >= 9000 && c <= 9999 {
					return "", "", nil, 0, callUnavailablef("legacy getAnonymousToken: VK call unavailable (error_code %d)", c)
				}
			}
			if captchaErr != nil && captchaErr.IsCaptchaError() {
				// Cached token was rejected — invalidate and retry from base data.
				if cachedSuccessToken != "" {
					invalidateCaptchaToken(link)
					cachedSuccessToken = ""
					data = baseData
				}
				solveMode, hasSolveMode := captchaSolveModeForAttempt(captchaSolveAttempt, manualCaptcha, autoCaptchaSliderPOC)
				// If slider POC already failed on a slider-confirmed captcha, the
				// invisible WebView can't solve it either — skip straight to the
				// visible dialog.
				if sliderEscalationFailed && solveMode == captchaSolveModeManual {
					turnLog("[STREAM %d] [Captcha] Skipping invisible WebView (slider unsolved) — jumping to visible dialog", streamID)
					captchaSolveAttempt++
					solveMode, hasSolveMode = captchaSolveModeForAttempt(captchaSolveAttempt, manualCaptcha, autoCaptchaSliderPOC)
				}
				if !hasSolveMode {
					window := bumpCaptchaLockout()
					turnLog("[STREAM %d] [Captcha] No more solve modes available (attempt %d) — lockout %v", streamID, captchaSolveAttempt+1, window)
					return "", "", nil, 0, errCaptchaUnsolved
				}

				var successToken string
				var captchaKey string
				var solveErr error

				switch solveMode {
				case captchaSolveModeAuto:
					turnLog("[Captcha] Attempt %d. Try auto solving...", attempt+1)
					if captchaErr.SessionToken != "" && captchaErr.RedirectURI != "" {
						successToken, solveErr = solveVkCaptcha(ctx, captchaErr, streamID, client, profile, false)
						if solveErr != nil {
							turnLog("[STREAM %d] [Captcha] Auto captcha failed: %v", streamID, solveErr)
						}
						// Slider advertised in settings → escalate to slider POC right
						// now (don't waste a WebView round on a slider it can't solve).
						if errors.Is(solveErr, errSliderDetected) && autoCaptchaSliderPOC {
							turnLog("[STREAM %d] [Captcha] Slider detected — escalating to slider POC", streamID)
							successToken, solveErr = solveVkCaptcha(ctx, captchaErr, streamID, client, profile, true)
							if solveErr != nil {
								turnLog("[STREAM %d] [Captcha] Slider POC failed: %v", streamID, solveErr)
								sliderEscalationFailed = true
							}
						}
					} else {
						solveErr = fmt.Errorf("missing fields for auto solve")
					}
				case captchaSolveModeSliderPOC:
					turnLog("[Captcha] Attempt %d. Try slider solving...", attempt+1)
					if captchaErr.SessionToken != "" && captchaErr.RedirectURI != "" {
						successToken, solveErr = solveVkCaptcha(ctx, captchaErr, streamID, client, profile, true)
						if solveErr != nil {
							turnLog("[STREAM %d] [Captcha] Auto captcha slider POC failed: %v", streamID, solveErr)
						}
					} else {
						solveErr = fmt.Errorf("missing fields for slider POC auto solve")
					}
				case captchaSolveModeManual:
					turnLog("[STREAM %d] [Captcha] Triggering WebView captcha...", streamID)
					turnLog("[Captcha] Attempt %d. Web view solving...", attempt+1)
					turnLog("[Captcha] Opening WebView for manual solving...")
					solved, fromCache := solveCaptchaViaUI(link, captchaErr.RedirectURI, false)
					successToken = solved
					if successToken == captchaSliderSentinel {
						// Invisible WebView positively identified a slider. Run the
						// slider POC now — it's the only automated solver for sliders,
						// and the visible dialog (next mode) would just annoy the user.
						successToken = ""
						turnLog("[STREAM %d] [Captcha] WebView reported slider — escalating to slider POC", streamID)
						if captchaErr.SessionToken != "" && captchaErr.RedirectURI != "" {
							successToken, solveErr = solveVkCaptcha(ctx, captchaErr, streamID, client, profile, true)
							if solveErr != nil {
								turnLog("[STREAM %d] [Captcha] Slider POC failed: %v", streamID, solveErr)
							} else {
								turnLog("[Captcha] Slider POC solution SUCCESS! Got success_token")
								pushCaptchaToken(link, successToken, 4)
							}
						} else {
							solveErr = fmt.Errorf("missing fields for slider POC after WebView slider")
						}
					} else if successToken == "" {
						solveErr = fmt.Errorf("WebView captcha solving failed: returned empty token")
					} else if fromCache {
						solveErr = nil
						// Track it as a cached token so that, if VK rejects it, the
						// error-14 branch above drops it from the shared cache instead of
						// handing the same dead token to the next waiter.
						cachedSuccessToken = successToken
						turnLog("[Captcha] Reused success_token from a concurrent solve")
					} else {
						solveErr = nil
						turnLog("[Captcha] WebView solution SUCCESS! Got success_token")
						pushCaptchaToken(link, successToken, 4)
					}
				case captchaSolveModeManualVisible:
					turnLog("[STREAM %d] [Captcha] Triggering visible captcha dialog...", streamID)
					turnLog("[Captcha] Attempt %d. Visible dialog solving...", attempt+1)
					solved, fromCache := solveCaptchaViaUI(link, captchaErr.RedirectURI, true)
					successToken = solved
					if successToken == captchaSliderSentinel {
						// Defensive: the sentinel is not a token. It can only reach the
						// visible mode if the Kotlin side ran the invisible WebView
						// instead — submitting it to VK and caching it for the link would
						// poison every waiter on that link for four more uses.
						successToken = ""
						solveErr = fmt.Errorf("visible captcha returned slider sentinel instead of a token")
					} else if successToken == "" {
						solveErr = fmt.Errorf("Visible captcha solving failed: returned empty token")
					} else if fromCache {
						solveErr = nil
						// Track it as a cached token so that, if VK rejects it, the
						// error-14 branch above drops it from the shared cache instead of
						// handing the same dead token to the next waiter.
						cachedSuccessToken = successToken
						turnLog("[Captcha] Reused success_token from a concurrent solve")
					} else {
						solveErr = nil
						turnLog("[Captcha] Visible dialog solution SUCCESS! Got success_token")
						pushCaptchaToken(link, successToken, 4)
					}
				}

				if solveErr != nil {
					turnLog("[STREAM %d] [Captcha] %s failed (attempt %d): %v", streamID, captchaSolveModeLabel(solveMode), captchaSolveAttempt+1, solveErr)
					captchaSolveAttempt++
					nextSolveMode, hasNextSolveMode := captchaSolveModeForAttempt(captchaSolveAttempt, manualCaptcha, autoCaptchaSliderPOC)
					if hasNextSolveMode {
						turnLog("[STREAM %d] [Captcha] Falling back to %s...", streamID, captchaSolveModeLabel(nextSolveMode))
						continue
					}
					window := bumpCaptchaLockout()
					turnLog("[STREAM %d] [Captcha] Solve ladder exhausted — lockout %v", streamID, window)
					return "", "", nil, 0, errCaptchaUnsolved
				}

				if captchaErr.CaptchaAttempt == "0" || captchaErr.CaptchaAttempt == "" {
					captchaErr.CaptchaAttempt = "1"
				}

				captchaSolveAttempt = 0 // reset for next captcha (if any)

				if captchaKey != "" {
					data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&name=%s&captcha_key=%s&captcha_sid=%s&access_token=%s",
						link, escapedName, neturl.QueryEscape(captchaKey), captchaErr.CaptchaSid, token1)
				} else {
					data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&name=%s&captcha_key=&captcha_sid=%s&is_sound_captcha=0&success_token=%s&captcha_ts=%s&captcha_attempt=%s&access_token=%s",
						link, escapedName, captchaErr.CaptchaSid, neturl.QueryEscape(successToken), captchaErr.CaptchaTs, captchaErr.CaptchaAttempt, token1)
				}
				continue
			}
			// When VK returns error_code:10 after a captcha solve the submitted
			// success_token is stale — don't retry with the same token.
			// Instead reset to baseData so the next iteration gets a fresh
			// captcha challenge that the auto-solver can handle without user input.
			if errCode, ok2 := errObj["error_code"].(float64); ok2 && int(errCode) == 10 && retryErr10 < 3 {
				retryErr10++
				waitSec := retryErr10 * 3
				turnLog("[STREAM %d] VK error 10 — fresh captcha retry %d/3, wait %ds", streamID, retryErr10, waitSec)
				select {
				case <-ctx.Done():
					return "", "", nil, 0, ctx.Err()
				case <-time.After(time.Duration(waitSec) * time.Second):
				}
				// The anonym_token (token1) may have expired during captcha
				// solving — refresh it so VK doesn't reject the retry with
				// another error 10.
				newToken1, refreshErr := refreshAnonymToken()
				if refreshErr == nil && newToken1 != "" {
					token1 = newToken1
					turnLog("[STREAM %d] Token1 refreshed for retry %d", streamID, retryErr10)
				} else {
					turnLog("[STREAM %d] Token1 refresh failed for retry %d, reusing existing token1: %v", streamID, retryErr10, refreshErr)
				}
				// Reset to base data so VK issues a new captcha that auto-solver can handle.
				data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&name=%s&access_token=%s", link, escapedName, token1)
				baseData = data
				attempt = -1 // loop header will increment to 0
				continue
			}
			return "", "", nil, 0, fmt.Errorf("VK API error: %s", vkAPIErrorDescription(errObj))
		}

		responseRaw, okLoop := resp["response"]
		if !okLoop {
			return "", "", nil, 0, fmt.Errorf("invalid response structure for token2: 'response' not found (keys=%s)", responseKeys(resp))
		}

		respMap, okLoop := responseRaw.(map[string]interface{})
		if !okLoop {
			return "", "", nil, 0, fmt.Errorf("unexpected getAnonymousToken response (keys=%s)", responseKeys(resp))
		}

		token2Raw, okToken2 := respMap["token"]
		if !okToken2 {
			return "", "", nil, 0, fmt.Errorf("token2 not found in response (keys=%s)", responseKeys(resp))
		}

		token2, okLoop = token2Raw.(string)
		if !okLoop {
			return "", "", nil, 0, fmt.Errorf("token2 is not a string: %T", token2Raw)
		}

		break
	} // end of for

	turnLog("[VK Auth] Token 2 (messages token) received")

	vkDelayRandom(100, 150)

	// Token 3
	sessionData := fmt.Sprintf(`{"version":2,"device_id":"%s","client_version":1.1,"client_type":"SDK_JS"}`, uuid.New())
	data = fmt.Sprintf("session_data=%s&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA", neturl.QueryEscape(sessionData))
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, 0, err
	}
	if errMsg, ok := resp["error"].(string); ok && errMsg != "" {
		return "", "", nil, 0, fmt.Errorf("Token 3 API error: %s", errMsg)
	}
	token3Raw, ok := resp["session_key"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("token3 not found in response (keys=%s)", responseKeys(resp))
	}
	token3, ok := token3Raw.(string)
	if !ok {
		return "", "", nil, 0, fmt.Errorf("token3 is not a string: %T", token3Raw)
	}
	turnLog("[VK Auth] Token 3 (session_key) received")

	vkDelayRandom(100, 150)

	// Token 4 -> TURN Creds
	data = fmt.Sprintf("joinLink=%s&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s", neturl.QueryEscape(link), token2, token3)
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, 0, err
	}
	if errMsg, ok := resp["error"].(string); ok && errMsg != "" {
		return "", "", nil, 0, fmt.Errorf("Token 4 API error: %s", errMsg)
	}
	turnLog("[VK Auth] TURN credentials received")

	tsRaw, ok := resp["turn_server"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("turn_server not found in response (keys=%s)", responseKeys(resp))
	}
	ts, ok := tsRaw.(map[string]interface{})
	if !ok || ts == nil {
		return "", "", nil, 0, fmt.Errorf("invalid turn_server type: %T", tsRaw)
	}
	urlsRaw, ok := ts["urls"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("urls not found in turn_server (keys=%s)", responseKeys(ts))
	}
	urls, ok := urlsRaw.([]interface{})
	if !ok || len(urls) == 0 {
		return "", "", nil, 0, fmt.Errorf("invalid urls in turn_server (keys=%s)", responseKeys(ts))
	}

	// Parse and resolve EVERY TURN URL the API returns. assignRelays spreads the
	// streams over them; for each stream the rest are failover candidates.
	var addresses []string
	for _, u := range urls {
		urlStr, ok := u.(string)
		if !ok {
			continue
		}
		address := strings.TrimPrefix(strings.TrimPrefix(strings.Split(urlStr, "?")[0], "turn:"), "turns:")

		host, port, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			if ip := net.ParseIP(host); ip == nil {
				resolvedIP, resolveErr := hostCache.Resolve(ctx, host)
				if resolveErr != nil {
					turnLog("[TURN DNS] Warning: failed to resolve TURN server %s: %v", host, resolveErr)
				} else {
					address = net.JoinHostPort(resolvedIP, port)
					turnLog("[TURN DNS] Resolved TURN server %s -> %s", host, resolvedIP)
				}
			}
		}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return "", "", nil, 0, fmt.Errorf("invalid urls in turn_server (keys=%s)", responseKeys(ts))
	}

	usernameRaw, ok := ts["username"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("username not found in turn_server (keys=%s)", responseKeys(ts))
	}
	username, ok := usernameRaw.(string)
	if !ok || username == "" {
		return "", "", nil, 0, fmt.Errorf("username not found in turn_server (keys=%s)", responseKeys(ts))
	}
	credentialRaw, ok := ts["credential"]
	if !ok {
		return "", "", nil, 0, fmt.Errorf("credential not found in turn_server (keys=%s)", responseKeys(ts))
	}
	credential, ok := credentialRaw.(string)
	if !ok || credential == "" {
		return "", "", nil, 0, fmt.Errorf("credential not found in turn_server (keys=%s)", responseKeys(ts))
	}

	// Parse TTL from turn_server response (VK returns "lifetime" or "ttl" in seconds).
	var lifetimeSecs int
	if v, ok := ts["lifetime"].(float64); ok && v > 0 {
		lifetimeSecs = int(v)
	} else if v, ok := ts["ttl"].(float64); ok && v > 0 {
		lifetimeSecs = int(v)
	}
	turnLog("[VK Auth] TURN lifetime from API: %ds", lifetimeSecs)

	return username, credential, addresses, lifetimeSecs, nil
}
