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
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
	tlsclient "github.com/kiper292/tls-client"
)

// VK Calls anonymous flow — the captcha-free path to TURN credentials.
//
// Unlike the legacy chain (login.vk.com get_anonym_token → calls.getAnonymousToken
// on api.vk.com v5.282, which is captcha-gated with error_code 14), this flow
// uses the VK Connect app id on api.vk.me with the messages.* endpoints, which
// mint an OK anonym call token WITHOUT a captcha. The final OK CDN join
// (auth.anonymLogin + vchat.joinConversationByLink on calls.okcdn.ru) is the
// same handshake the legacy path already performs.
//
// Ported from amurcanov/proxy-turn-vk-android#218 (itself ported from the iOS
// client), adapted to reuse our protected-socket TLS client, DNS resolver and
// turn_server lifetime parsing.
const (
	vkConnectClientID     = "8093730"
	vkCallsAPIHost        = "internal.api.vk.ru"
	vkCallsAnonAPIVersion = "5.276"
	vkCallsOKHost         = "https://calls.okcdn.ru/fb.do"
	vkCallsOKAppKey       = "CGMMEJLGDIHBABABA"
)

// errCallUnavailable marks a terminal "the VK call is gone" failure: the call
// ended, was deleted, or the join link is invalid/expired. No captcha,
// credential rotation or retry can recover it, so the caller must stop instead
// of falling back to the legacy captcha chain (which would burn credentials and
// prompt the user for a captcha it can never satisfy). The message carries the
// "CALL_UNAVAILABLE" marker so the string-matching pre-fetch caller in
// turn-client.go recognises it, while Go callers can use isCallUnavailable.
var errCallUnavailable = errors.New("CALL_UNAVAILABLE")

func callUnavailablef(format string, a ...interface{}) error {
	return fmt.Errorf("%w: "+format, append([]interface{}{errCallUnavailable}, a...)...)
}

func isCallUnavailable(err error) bool { return errors.Is(err, errCallUnavailable) }

// errVKCallsTransient marks a failure that says nothing about the request and is
// worth simply repeating: VK's own "come back later" codes, an HTTP 5xx, or a
// request that never produced a parsable answer.
//
// It exists because failing this flow is not free. The caller falls through to
// the legacy chain, and that is where the captcha lives — so one hiccup at VK
// used to cost the user a full-screen captcha dialog for a call that would have
// gone through a second later.
var errVKCallsTransient = errors.New("transient VK Calls failure")

// errVKCallsCaptchaGate marks VK's captcha gate (error_code 14) on the captcha-
// free flow. A verdict on this client rather than on the call: fetchVkCreds
// answers it with the legacy chain, which is where the captcha lives, and the
// link check (vk_link_check.go) reports it as "cannot tell" rather than guess.
var errVKCallsCaptchaGate = errors.New("VK captcha gate")

func transientVKCallsf(format string, a ...interface{}) error {
	return fmt.Errorf("%w: "+format, append([]interface{}{errVKCallsTransient}, a...)...)
}

func isTransientVKCalls(err error) bool { return errors.Is(err, errVKCallsTransient) }

// errVKCallsNoResponse marks a request that got no response at all — the HTTP
// client gave up before any status line — as opposed to one VK (or something
// speaking for it) answered: a 5xx, an error_code, a body that is not JSON.
var errVKCallsNoResponse = errors.New("request failed")

// errVKCallsOwnNetwork marks a flow that never reached VK because the phone's own
// network failed it: not one DNS server was reached, protect() refused the
// socket, the local stack had no route, or the network was left mid-attempt. It
// rides on top of the transient error it ended with, so it is still "try later"
// to everything that only asks that (the link check).
//
// fetchVkCreds does not answer it with the legacy chain unless the legacy host
// resolves (see there). That chain needs the same network — DNS for
// login.vk.ru, a socket to api.vk.ru — so it can only fail the same way, or, if
// the network comes back while it runs, get to VK by the one path that shows a
// captcha, for a call the captcha-free flow would have joined a second later.
// Field log 28.09 06:45: DNS dead for 14s on a cellular network, three attempts
// spent on it, then the legacy chain and a captcha (solved automatically that
// time), 31s to the first stream.
var errVKCallsOwnNetwork = errors.New("VK unreachable from this network")

func isVKCallsOwnNetwork(err error) bool { return errors.Is(err, errVKCallsOwnNetwork) }

// ownNetworkFailure reports whether an attempt begun at started failed on the
// phone's side before VK could say anything. Only a request that got no response
// qualifies: anything VK answered, even while the network changed under it, is
// VK's. A failed lookup is judged by the lookup alone — ours only if no DNS
// server was reached; one that was makes it the name's, whatever errno another
// server's socket carried. Otherwise ours: protect() refused, the local stack
// refused the route, or the network was left mid-attempt. What stays VK's: a
// timeout or a reset on a socket that did connect, a refusal, a TLS failure —
// silence from VK on a network that answers DNS may be VK or a filter in front
// of it, and the legacy chain goes to other hosts, so that keeps its fallback.
func ownNetworkFailure(err error, started time.Time) bool {
	if !errors.Is(err, errVKCallsNoResponse) {
		return false
	}
	if reached, isLookup := dnsLookupOutcome(err); isLookup {
		return !reached
	}
	return errors.Is(err, errSocketNotProtected) || relayNotToBlame(err, started)
}

// isRetryableVKCode reports whether a VK error_code is VK asking us to come back
// rather than a verdict on the request: 1 (unknown error), 6 (too many requests
// per second) and 10 (internal server error) are all documented as "try again".
// Notably absent is 14: a captcha gate is a verdict, and the legacy chain — not
// a retry — is what can answer it.
func isRetryableVKCode(code int) bool {
	switch code {
	case 1, 6, 10:
		return true
	default:
		return false
	}
}

// isFatalVKCallCode reports whether a VK api.vk.me error_code means the call is
// permanently unreachable. Ported from amurcanov/proxy-turn-vk-android@d95b65b5:
// 951 (call not found) and 954 (invalid/expired join link) on the messages.*
// endpoints. The legacy calls.getAnonymousToken 9xxx call domain is classified
// separately in getTokenChain, since 9005 there means CALL_REQUIRES_AUTH.
func isFatalVKCallCode(code int) bool {
	switch code {
	case 951, 954:
		return true
	default:
		return false
	}
}

const (
	// vkCallsAttempts bounds how many times the whole flow runs before the caller
	// falls through to the legacy captcha chain. Three attempts cost at most ~2s
	// of extra requests; the captcha they avoid costs a dialog and six seconds of
	// the user's attention, so the trade is lopsided in favour of retrying.
	vkCallsAttempts = 3
	// vkCallsRetryDelay is the per-attempt backoff step, jittered below. Kept
	// short because the flow itself takes under a second and the whole point is
	// to beat the captcha detour rather than to wait out a real outage.
	vkCallsRetryDelay = 400 * time.Millisecond
)

// Attempts that failed on the phone's own network (ownNetworkFailure) are not
// counted against vkCallsAttempts: they say nothing about VK, and there is no
// captcha-free alternative to fall back to. They repeat instead, every
// vkCallsOwnNetworkRetryDelay, until vkCallsOwnNetworkBudget has passed since
// the flow began. The budget covers the outages the field shows — DNS dead for
// 13-16s on a cellular network just woken or just attached (28.09 06:45, 29.09
// 06:37) — and stays inside the link check's 45s. With every resolver silent an
// attempt itself takes ~5s (the hedged walk of the server list), so the delay
// only spaces out the instant failures, such as protect() refused.
var (
	vkCallsOwnNetworkBudget     = 30 * time.Second
	vkCallsOwnNetworkRetryDelay = time.Second
)

// getVKCredsViaVKCalls returns (username, password, resolvedTurnAddrs,
// lifetimeSecs, error) from the VK Calls anonymous flow, repeating the whole
// flow while VK answers with something transient.
//
// The retry is deliberately of the whole flow rather than the failing step: each
// attempt is a fresh anonymous device with its own token chain, so a step that
// failed is not resumed under an identity VK has already refused. Steps 1-2 are
// two extra cheap requests, which is the entire cost.
func getVKCredsViaVKCalls(ctx context.Context, link string, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {
	flowStarted := time.Now()
	// Per flow, not per attempt: the client pools its connections, and an
	// attempt may run over one an earlier attempt dialled from memory.
	rememberedDials := rememberedDialsOf(client)
	rememberedAtStart := rememberedDials()
	attempt := 1 // attempts VK had a say in; see vkCallsOwnNetworkBudget
	for {
		attemptStarted := time.Now()
		user, pass, addrs, lifetime, err := vkCallsAttemptFn(ctx, link, client, profile)
		if err == nil {
			return user, pass, addrs, lifetime, nil
		}
		// A cancelled context is our own teardown, and a non-transient error is a
		// verdict — captcha gate, dead call, malformed link. Neither is worth a
		// second identical trip to VK.
		if ctx.Err() != nil || !isTransientVKCalls(err) {
			return "", "", nil, 0, err
		}

		var delay time.Duration
		if ownNetworkFailure(err, attemptStarted) || silentOverRemembered(err, rememberedAtStart, rememberedDials()) {
			if time.Since(flowStarted) >= vkCallsOwnNetworkBudget {
				return "", "", nil, 0, fmt.Errorf("%w: %w", errVKCallsOwnNetwork, err)
			}
			delay = vkCallsOwnNetworkRetryDelay + time.Duration(rand.Int63n(int64(vkCallsOwnNetworkRetryDelay)/4+1))
			turnLog("[VKCalls] attempt did not reach VK (%v) — our network, not counted; retrying in %v (%v of %v spent)",
				err, delay.Round(time.Millisecond), time.Since(flowStarted).Round(time.Second), vkCallsOwnNetworkBudget)
		} else {
			if attempt == vkCallsAttempts {
				return "", "", nil, 0, err
			}
			delay = time.Duration(attempt)*vkCallsRetryDelay + time.Duration(rand.Intn(300))*time.Millisecond
			turnLog("[VKCalls] attempt %d/%d failed (%v) — retrying in %v", attempt, vkCallsAttempts, err, delay.Round(time.Millisecond))
			attempt++
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return "", "", nil, 0, ctx.Err()
		}
	}
}

// vkCallsAttemptFn is vkCallsAttempt; a test replaces it to drive the retry
// loop without VK.
var vkCallsAttemptFn = vkCallsAttempt

// vkCallsAttempt runs the 5-step VK Calls anonymous flow once. It reuses the
// caller's TLS client so requests still go over wgProtectSocket-bound sockets.
//
// device_id is freshly generated per attempt, deliberately. Sourcing it from the
// persisted captcha persona instead made every credential group present the SAME
// anonymous device, and groups fetch concurrently (vkSemaphore admits two) into
// the same call: two identical devices racing one messages.getAnonymCallToken,
// which VK answers with error_code 10.
func vkCallsAttempt(ctx context.Context, link string, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {
	deviceID := uuid.New().String()
	name := generateName()
	nameEnc := neturl.QueryEscape(name)
	linkURL := neturl.QueryEscape("https://vk.ru/call/join/" + link)

	doRequest := func(step, url string) (map[string]interface{}, error) {
		req, err := fhttp.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(nil))
		if err != nil {
			return nil, fmt.Errorf("%s: create request: %w", step, withoutRequestURL(err))
		}
		req.Header.Set("User-Agent", profile.UserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", profileAcceptLanguage(profile))

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, transientVKCallsf("%s: %w: %w", step, errVKCallsNoResponse, withoutRequestURL(err))
		}
		defer func() { _ = httpResp.Body.Close() }()

		if httpResp.StatusCode >= 500 {
			return nil, transientVKCallsf("%s: HTTP %d", step, httpResp.StatusCode)
		}
		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			return nil, transientVKCallsf("%s: read response: %w", step, err)
		}
		var resp map[string]interface{}
		if err := json.Unmarshal(body, &resp); err != nil {
			// Not JSON at all: a truncated body, or an interstitial from something
			// between us and VK. Either way the next attempt may well get an answer.
			return nil, transientVKCallsf("%s: unmarshal JSON: %w", step, err)
		}
		return resp, nil
	}

	// Step 1: auth.getAnonymToken (VK Connect app id) → anonymous_token.
	step1URL := fmt.Sprintf(
		"https://%s/method/auth.getAnonymToken?v=%s&client_id=%s&link=%s&device_id=%s&anonymName=%s&lang=en",
		vkCallsAPIHost, vkCallsAnonAPIVersion, vkConnectClientID, linkURL, deviceID, nameEnc,
	)
	resp1, err := doRequest("step1 auth.getAnonymToken", step1URL)
	if err != nil {
		return "", "", nil, 0, err
	}
	if apiErr := vkCallsAPIError("step1 auth.getAnonymToken", resp1); apiErr != nil {
		return "", "", nil, 0, apiErr
	}
	anonymToken, err := extractVKCallsStr(resp1, "response", "token")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step1 parse anonymous_token: %w", err)
	}
	anonymTokenEnc := neturl.QueryEscape(anonymToken)
	turnLog("[VKCalls] step1 OK, anonymous_token (%d chars)", len(anonymToken))

	// Step 2: messages.getCallPreview → user_id + secret.
	step2URL := fmt.Sprintf(
		"https://%s/method/messages.getCallPreview?v=%s&anonymous_token=%s&device_id=%s&extended=1&fields=first_name,last_name,photo_200&lang=en&link=%s",
		vkCallsAPIHost, vkCallsAnonAPIVersion, anonymTokenEnc, deviceID, linkURL,
	)
	resp2, err := doRequest("step2 messages.getCallPreview", step2URL)
	if err != nil {
		return "", "", nil, 0, err
	}
	if apiErr := vkCallsAPIError("step2 messages.getCallPreview", resp2); apiErr != nil {
		return "", "", nil, 0, apiErr
	}
	userIDFloat, err := extractVKCallsFloat(resp2, "response", "user_id")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step2 parse user_id: %w", err)
	}
	userIDStr := fmt.Sprintf("%.0f", userIDFloat)
	secret, err := extractVKCallsStr(resp2, "response", "secret")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step2 parse secret: %w", err)
	}
	turnLog("[VKCalls] step2 OK, user_id=%s, secret (%d chars)", userIDStr, len(secret))

	// Step 3: messages.getAnonymCallToken (user_id, secret) → OK anonym token.
	step3URL := fmt.Sprintf(
		"https://%s/method/messages.getAnonymCallToken?v=%s&anonymous_token=%s&device_id=%s&link=%s&name=%s&user_id=%s&secret=%s&lang=en",
		vkCallsAPIHost, vkCallsAnonAPIVersion, anonymTokenEnc, deviceID, linkURL, nameEnc, userIDStr, neturl.QueryEscape(secret),
	)
	resp3, err := doRequest("step3 messages.getAnonymCallToken", step3URL)
	if err != nil {
		return "", "", nil, 0, err
	}
	if apiErr := vkCallsAPIError("step3 messages.getAnonymCallToken", resp3); apiErr != nil {
		return "", "", nil, 0, apiErr
	}
	okAnonymToken, err := extractVKCallsStr(resp3, "response", "token")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step3 parse OK anonym token: %w", err)
	}
	turnLog("[VKCalls] step3 OK, OK anonymToken (%d chars)", len(okAnonymToken))

	// Step 4: auth.anonymLogin on the OK CDN → session_key.
	okDeviceID := uuid.New().String()
	step4URL := vkCallsOKHost + "?session_data=" +
		neturl.QueryEscape(fmt.Sprintf(`{"version":2,"device_id":"%s","client_version":"1.0.1"}`, okDeviceID)) +
		"&method=auth.anonymLogin&format=JSON&application_key=" + vkCallsOKAppKey
	resp4, err := doRequest("step4 auth.anonymLogin", step4URL)
	if err != nil {
		return "", "", nil, 0, err
	}
	if okErr := vkCallsOKError("step4 auth.anonymLogin", resp4); okErr != nil {
		return "", "", nil, 0, okErr
	}
	sessionKey, err := extractVKCallsStr(resp4, "session_key")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step4 parse session_key: %w", err)
	}
	turnLog("[VKCalls] step4 OK, session_key (%d chars)", len(sessionKey))

	// Step 5: vchat.joinConversationByLink → turn_server creds.
	step5URL := fmt.Sprintf(
		"%s?joinLink=%s&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=%s&session_key=%s",
		vkCallsOKHost, neturl.QueryEscape(link), okAnonymToken, vkCallsOKAppKey, sessionKey,
	)
	resp5, err := doRequest("step5 vchat.joinConversationByLink", step5URL)
	if err != nil {
		return "", "", nil, 0, err
	}
	if okErr := vkCallsOKError("step5 vchat.joinConversationByLink", resp5); okErr != nil {
		return "", "", nil, 0, okErr
	}

	user, pass, addrs, lifetime, err := parseVKCallsTurnServer(ctx, resp5)
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("step5 %w", err)
	}
	turnLog("[VKCalls] SUCCESS — TURN urls=%d, lifetime=%ds (no captcha)", len(addrs), lifetime)
	return user, pass, addrs, lifetime, nil
}

// withoutRequestURL drops the URL a url.Error prints with its cause: every VK
// Calls request carries the join link (and the tokens minted so far) in its
// query string, and the error ends up in the log.
func withoutRequestURL(err error) error {
	var urlErr *neturl.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// parseVKCallsTurnServer extracts username/credential, resolves every TURN URL
// through our DNS cache and reads the lifetime/ttl — mirroring the legacy chain.
func parseVKCallsTurnServer(ctx context.Context, resp map[string]interface{}) (string, string, []string, int, error) {
	ts, ok := resp["turn_server"].(map[string]interface{})
	if !ok || ts == nil {
		return "", "", nil, 0, fmt.Errorf("turn_server not found in response")
	}
	username, _ := ts["username"].(string)
	credential, _ := ts["credential"].(string)
	if username == "" || credential == "" {
		return "", "", nil, 0, fmt.Errorf("turn_server username/credential missing")
	}
	urls, ok := ts["urls"].([]interface{})
	if !ok || len(urls) == 0 {
		return "", "", nil, 0, fmt.Errorf("turn_server.urls empty")
	}

	var addresses []string
	for _, u := range urls {
		urlStr, ok := u.(string)
		if !ok {
			continue
		}
		address := strings.TrimPrefix(strings.TrimPrefix(strings.Split(urlStr, "?")[0], "turn:"), "turns:")
		if host, port, splitErr := net.SplitHostPort(address); splitErr == nil {
			if ip := net.ParseIP(host); ip == nil {
				if resolvedIP, resolveErr := hostCache.Resolve(ctx, host); resolveErr != nil {
					turnLog("[VKCalls] Warning: failed to resolve TURN server %s: %v", host, resolveErr)
				} else {
					address = net.JoinHostPort(resolvedIP, port)
					turnLog("[VKCalls] Resolved TURN server %s -> %s", host, resolvedIP)
				}
			}
		}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return "", "", nil, 0, fmt.Errorf("turn_server.urls had no usable addresses")
	}

	var lifetimeSecs int
	if v, ok := ts["lifetime"].(float64); ok && v > 0 {
		lifetimeSecs = int(v)
	} else if v, ok := ts["ttl"].(float64); ok && v > 0 {
		lifetimeSecs = int(v)
	}
	return username, credential, addresses, lifetimeSecs, nil
}

// vkCallsAPIError reports a VK API ("api.vk.me") error. error_code 14 is the
// captcha gate — surfaced distinctly so the log makes clear the captcha-free
// flow hit a captcha and the caller is falling back to the legacy path.
func vkCallsAPIError(step string, resp map[string]interface{}) error {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return nil
	}
	code, _ := errObj["error_code"].(float64)
	msg, _ := errObj["error_msg"].(string)
	if code == 0 && msg == "" {
		return nil
	}
	if isFatalVKCallCode(int(code)) {
		return callUnavailablef("%s: VK call unavailable (error_code %d): %s", step, int(code), msg)
	}
	if int(code) == 14 {
		return fmt.Errorf("%s: %w (error_code 14): %s", step, errVKCallsCaptchaGate, msg)
	}
	// 960 is how messages.getCallPreview refuses anonymous joins ("Call requires
	// auth: anonymous calls are disabled" — every link since 2026-12-02, made-up
	// ones included); 9005 is the legacy call domain's word for the same
	// (getTokenChain maps it to CALL_REQUIRES_AUTH there), and on 12-02 the
	// legacy chain answered 9005 to every link this flow got 960 for. So
	// fetchVkCreds acts on it: the signed-in VK account if there is one, never
	// the legacy chain (vk_account.go).
	if int(code) == 960 || int(code) == 9005 {
		return fmt.Errorf("%w: %s: VK API error_code=%d: %s", errCallRequiresAuth, step, int(code), msg)
	}
	if isRetryableVKCode(int(code)) {
		return transientVKCallsf("%s: VK API error_code=%d: %s", step, int(code), msg)
	}
	return fmt.Errorf("%s: VK API error_code=%d: %s", step, int(code), msg)
}

// vkCallsOKError reports an OK CDN ("calls.okcdn.ru") error, which surfaces as a
// top-level error_code/error_msg rather than a nested "error" object.
func vkCallsOKError(step string, resp map[string]interface{}) error {
	if msg, ok := resp["error"].(string); ok && msg != "" {
		return fmt.Errorf("%s: OK CDN error: %s", step, msg)
	}
	code, ok := resp["error_code"].(float64)
	if !ok || code == 0 {
		return nil
	}
	msg, _ := resp["error_msg"].(string)
	// The preceding step just minted this token, yet OK can call it missing
	// (not_found) or expired (outdated) at join: a transient VK/OK handoff
	// failure, not a request for a captcha. On 25.09 a phone got "outdated"
	// 85 ms after step 3, and the same link went through on every later try.
	// Retry the entire anonymous flow within its existing three-attempt budget.
	if int(code) == 100 && (strings.Contains(msg, "error.webrtc.auth.anonym_token.not_found") ||
		strings.Contains(msg, "error.webrtc.auth.anonym_token.outdated")) {
		return transientVKCallsf("%s: OK CDN error_code=%d: %s", step, int(code), msg)
	}
	if isOKCallGone(int(code), msg) {
		return callUnavailablef("%s: VK call unavailable (OK CDN error_code=%d): %s", step, int(code), msg)
	}
	return fmt.Errorf("%s: OK CDN error_code=%d: %s", step, int(code), msg)
}

// isOKCallGone: OK's answer at the join to a link whose call no longer exists,
// error_code 1107 EXTERNAL_API_ERROR around VK's "9000:Call not found". Seen
// 2026-12-03 joining as the signed-in account: the own call started at 18:31
// (calls.start) was gone by 01:23. Joined as an account, nothing before the join
// can tell — messages.getCallPreview answers every link with 960 — so this is
// the first word that the call is gone. Read as a generic error it was retried
// by every worker of the group, two account joins a second, and the start never
// returned the -4 that has the app start a new own call.
func isOKCallGone(code int, msg string) bool {
	return code == 1107 && (strings.Contains(msg, " 9000:") || strings.Contains(strings.ToLower(msg), "call not found"))
}

func extractVKCallsStr(resp map[string]interface{}, keys ...string) (string, error) {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("expected map at key %q, got %T", k, cur)
		}
		cur = m[k]
	}
	s, ok := cur.(string)
	if !ok {
		return "", fmt.Errorf("expected string at path %v, got %T", keys, cur)
	}
	return s, nil
}

func extractVKCallsFloat(resp map[string]interface{}, keys ...string) (float64, error) {
	var cur interface{} = resp
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return 0, fmt.Errorf("expected map at key %q, got %T", k, cur)
		}
		cur = m[k]
	}
	f, ok := cur.(float64)
	if !ok {
		return 0, fmt.Errorf("expected number at path %v, got %T", keys, cur)
	}
	return f, nil
}
