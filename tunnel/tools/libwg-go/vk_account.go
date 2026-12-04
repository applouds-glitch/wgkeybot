/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"strings"
	"sync/atomic"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
	tlsclient "github.com/kiper292/tls-client"
)

// TURN credentials as a signed-in VK user.
//
// VK closed anonymous joins to calls on 2026-12-02 (first seen 12:36 MSK in a
// user's log, the last anonymous success 12-01 22:59): messages.getCallPreview
// answers every link — real or made up — with 960 "Call requires auth:
// anonymous calls are disabled", the legacy calls.getAnonymousToken with 9005,
// and OK's vchat.joinConversationByLink without an anonymToken with 457. A
// logged-in VK user still joins. The app signs the user in to VK in a WebView
// and hands native the session cookies (wgSetVkAccount); fetchVkCreds comes
// here when the anonymous flow is refused.
//
// Ported from anton48/vk-turn-proxy-ios pkg/proxy/creds_vkcookie.go (written
// for the 2026-06-24 outage, from ildarmaga/pwdtt-client 550a6cc):
//
//	remixsid + p → login.vk.ru/?act=web_token        → web access_token
//	             → api.vk.ru calls.getSettings        → OK application key
//	             → api.vk.ru messages.getCallToken    → call token + OK API base
//	             → OK auth.anonymLogin, auth_token in session_data → session_key
//	             → OK vchat.joinConversationByLink, no anonymToken → turn_server
//
// The cookies are the user's VK session: they never reach the log, and neither
// do the tokens minted from them.
const (
	vkAccountHost       = "vk.ru"
	vkAccountAppID      = "6287487" // VK web app, as in the legacy chain
	vkAccountAPIVersion = "5.280"
	vkAccountAppVersion = "1.1"
	// vkAuthFailedCode is VK's "User authorization failed": the token from the
	// cookies is no longer good.
	vkAuthFailedCode = 5
	// vkUserGoneCode is VK's "User was deleted or banned": the account itself is
	// closed to the API — deleted, blocked, or frozen until its owner confirms
	// it. Seen 2026-12-02 on calls.getSettings right after a fresh sign-in, the
	// web token minted fine; every retry got the same, half a minute apart.
	vkUserGoneCode = 18
)

// vkAccountCookie is the Cookie header of the signed-in VK session
// ("remixsid=…; p=…"), "" when nobody is signed in.
var vkAccountCookie atomic.Pointer[string]

// vkAccountUserAgent is the User-Agent of the browser the user signed in to VK
// with — the phone's WebView (VkAccount.userAgent) — "" when the app named none.
var vkAccountUserAgent atomic.Pointer[string]

// wgSetVkAccount is the app's word on the VK session: the Cookie header, or ""
// after a sign-out, and the User-Agent of the WebView it was signed in with.
// TurnProxyManager sets it before every proxy start.
//
//export wgSetVkAccount
func wgSetVkAccount(cookieC, userAgentC *C.char) {
	setVKAccountCookie(C.GoString(cookieC))
	setVKAccountUserAgent(C.GoString(userAgentC))
}

func setVKAccountUserAgent(ua string) {
	ua = strings.TrimSpace(ua)
	vkAccountUserAgent.Store(&ua)
}

func vkAccountUserAgentValue() string {
	if ua := vkAccountUserAgent.Load(); ua != nil {
		return *ua
	}
	return ""
}

// vkAccountIdentity is the browser every request made as the signed-in user
// presents: the one the user signed in with, ok false if ua names no Chrome
// major to pair a ClientHello with (vkChromeClientProfile).
//
// Not the session identity (vkSessionIdentity) the anonymous flow and the
// captcha use. That one is the captcha persona, whose Android version is drawn
// at random and changes every few attempts or 6 hours (CaptchaPersona): VK saw
// the sign-in from the phone's WebView, then the session went on from a browser
// claiming another device, and another again later — what a stolen session
// looks like (2026-12-02, set against anton48/vk-turn-proxy-ios, whose cookie
// path sends the WKWebView User-Agent it captured on every request). A WebView
// is Chrome of its major, so the ClientHello and the shuffled extension order
// are the session client's.
//
// What stays per request: the OK device_id of each fetch (getVKCredsViaAccount)
// is new, as anton48's — one shared by the groups that fetch in parallel made
// them one device joining one call twice, error_code 10 (CaptchaPersona).
func vkAccountIdentity(ua string) (Profile, int, bool) {
	ua = strings.TrimSpace(ua)
	if ua == "" || len(ua) > 512 || strings.IndexFunc(ua, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return Profile{}, 0, false
	}
	major := chromeMajorFromUA(ua)
	if major <= 0 {
		return Profile{}, 0, false
	}
	return Profile{UserAgent: ua, AcceptLanguage: vkRussianAcceptLanguage}, major, true
}

// vkUserAgentTag names a User-Agent in the log by a short digest: two lines
// with the same tag went out as the same browser, which is what a reconnect is
// to keep (vkAccountIdentity; on 2026-12-03 the Pixel's WebView gave two
// processes two strings).
func vkUserAgentTag(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:3])
}

// newVKAccountClient is the client for requests as the signed-in user, under
// vkAccountIdentity of ua; a nil client and no error when ua gives none: the
// caller's session client serves, as before the sign-in's browser was known. A
// test replaces it.
var newVKAccountClient = func(dialFor vkDialMaker, ua string) (tlsclient.HttpClient, Profile, int, error) {
	profile, major, ok := vkAccountIdentity(ua)
	if !ok {
		return nil, Profile{}, 0, nil
	}
	client, err := newVKClientAs(dialFor, major)
	if err != nil {
		return nil, Profile{}, 0, err
	}
	return client, profile, major, nil
}

func setVKAccountCookie(cookie string) {
	cookie = strings.TrimSpace(cookie)
	vkAccountCookie.Store(&cookie)
}

func vkAccountCookieHeader() string {
	if c := vkAccountCookie.Load(); c != nil {
		return *c
	}
	return ""
}

// vkAccountKey names the VK sign-in a TURN credential is fetched under, for the
// credential store (turn_creds_store.go): "" with nobody signed in, otherwise a
// one-way digest of the session's cookies — enough to tell one sign-in from
// another, nothing the cookies can be read back from.
//
// A sign-in, not an account: signing in again to the same account counts as
// another, and the credentials of the one before are fetched anew, one VK
// round trip. A credential is kept only for the sign-in that fetched it, as
// anton48/vk-turn-proxy-ios empties its cache on a switch between anonymous and
// cookie credentials: after a sign-out the one minted under the account would
// otherwise serve for hours more (its lifetime is stamped into the username),
// the tunnel still riding the account the user just signed out of; after a
// switch to another account — the one before frozen, VK error 18 — it would
// keep counting the old account's allocations against its quota (about ten
// per relay, the ghosts of the sessions before included).
func vkAccountKey(cookie string) string {
	if cookie == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("wgkeybot vk account\x00" + cookie))
	return hex.EncodeToString(sum[:8])
}

// errVKAccountRejected: VK no longer accepts the signed-in session (the user
// signed out elsewhere, changed the password, or the cookies expired). It wraps
// errCallRequiresAuth, so every path that stops on a call needing an account
// stops on it too; the "VK_LOGIN_REJECTED" marker tells the app to forget the
// cookies and ask for a new sign-in (wgTurnProxyStart's -6, the fatal reason).
var errVKAccountRejected = errors.New("VK_LOGIN_REJECTED")

func vkAccountRejectedf(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %w: "+format, append([]interface{}{errCallRequiresAuth, errVKAccountRejected}, a...)...)
}

// errVKAccountBanned: VK says the signed-in account is deleted or banned (error
// 18). A rejection like errVKAccountRejected, which it wraps, except that
// signing in again to the same account will not help: the app asks for
// another one (wgTurnProxyStart's -7).
var errVKAccountBanned = errors.New("VK_ACCOUNT_BANNED")

func vkAccountBannedf(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %w: %w: "+format, append([]interface{}{errCallRequiresAuth, errVKAccountRejected, errVKAccountBanned}, a...)...)
}

// vkAccountAPI is one conversation with VK as the signed-in user: the session
// cookies go to VK's own hosts only, as a browser would send them, and the web
// token rides as a bearer. Shared by the credential fetch and the own call
// (vk_own_call.go).
type vkAccountAPI struct {
	ctx     context.Context
	cookie  string
	client  tlsclient.HttpClient
	profile Profile
}

func (a vkAccountAPI) post(step, endpoint string, form neturl.Values, bearer string) (map[string]interface{}, error) {
	req, err := fhttp.NewRequestWithContext(a.ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%s: create request: %w", step, withoutRequestURL(err))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", a.profile.UserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", profileAcceptLanguage(a.profile))
	req.Header.Set("Origin", "https://"+vkAccountHost)
	req.Header.Set("Referer", "https://"+vkAccountHost+"/")
	// The VK session goes to VK's own hosts only, as a browser would send it:
	// OK knows the user by the call token in session_data, not by VK's cookies.
	if host := req.URL.Hostname(); host == vkAccountHost || strings.HasSuffix(host, "."+vkAccountHost) {
		req.Header.Set("Cookie", a.cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, transientVKCallsf("%s: %w: %w", step, errVKCallsNoResponse, withoutRequestURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 {
		return nil, transientVKCallsf("%s: HTTP %d", step, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, transientVKCallsf("%s: read response: %w", step, err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, transientVKCallsf("%s: unmarshal JSON (HTTP %d)", step, resp.StatusCode)
	}
	return out, nil
}

// vkAccountAPIError classifies a VK API error in resp, nil without one.
func vkAccountAPIError(step string, resp map[string]interface{}) error {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return nil
	}
	code, _ := errObj["error_code"].(float64)
	msg, _ := errObj["error_msg"].(string)
	if int(code) == vkAuthFailedCode {
		return vkAccountRejectedf("%s: VK API error_code=%d: %s", step, int(code), msg)
	}
	if int(code) == vkUserGoneCode {
		return vkAccountBannedf("%s: VK API error_code=%d: %s", step, int(code), msg)
	}
	if isRetryableVKCode(int(code)) {
		return transientVKCallsf("%s: VK API error_code=%d: %s", step, int(code), msg)
	}
	return fmt.Errorf("%s: VK API error_code=%d: %s", step, int(code), msg)
}

// webToken is step 1: the session cookies → a web access token of VK's web app
// (vkAccountAppID) and the id of the user it is for, 0 if VK names none. An
// empty token is VK's answer to a session that is no longer signed in.
func (a vkAccountAPI) webToken(step string) (string, int64, error) {
	resp, err := a.post(step, "https://login."+vkAccountHost+"/?act=web_token",
		neturl.Values{"version": {"1"}, "app_id": {vkAccountAppID}}, "")
	if err != nil {
		return "", 0, err
	}
	token, _ := extractVKCallsStr(resp, "data", "access_token")
	if token == "" {
		kind, _ := resp["type"].(string)
		return "", 0, vkAccountRejectedf("%s: no access_token (type=%q)", step, kind)
	}
	uid, _ := extractVKCallsFloat(resp, "data", "user_id")
	return token, int64(uid), nil
}

// getVKCredsViaAccount returns (username, password, resolvedTurnAddrs,
// lifetimeSecs, error) for the call as the signed-in VK user. One attempt: the
// worker's backoff repeats a fetch that failed on the way.
func getVKCredsViaAccount(ctx context.Context, link, cookie string, client tlsclient.HttpClient, profile Profile) (string, string, []string, int, error) {
	if cookie == "" {
		return "", "", nil, 0, vkAccountRejectedf("no VK session")
	}
	api := vkAccountAPI{ctx: ctx, cookie: cookie, client: client, profile: profile}
	post, apiError := api.post, vkAccountAPIError

	// Step 1: the session cookies → a web access token.
	accessToken, uid, err := api.webToken("account step1 web_token")
	if err != nil {
		return "", "", nil, 0, err
	}
	// Whose token it is says whether the session was a whole sign-in; the id
	// itself stays out of the log.
	turnLog("[VK Account] step1 OK, web access token (user id %s)", map[bool]string{true: "set", false: "missing"}[uid > 0])

	// Step 2: the OK application key calls use. VK's own default if it names none.
	resp2, err := post("account step2 calls.getSettings", "https://api."+vkAccountHost+"/method/calls.getSettings",
		neturl.Values{"v": {vkAccountAPIVersion}}, accessToken)
	if err != nil {
		return "", "", nil, 0, err
	}
	if apiErr := apiError("account step2 calls.getSettings", resp2); apiErr != nil {
		return "", "", nil, 0, apiErr
	}
	appKey, _ := extractVKCallsStr(resp2, "response", "settings", "public_key")
	if appKey == "" {
		appKey, _ = extractVKCallsStr(resp2, "response", "public_key")
	}
	if appKey == "" {
		appKey = vkCallsOKAppKey
	}

	// Step 3: a call token for this user and the OK API it is good on.
	resp3, err := post("account step3 messages.getCallToken", "https://api."+vkAccountHost+"/method/messages.getCallToken",
		neturl.Values{"v": {vkAccountAPIVersion}, "env": {"production"}}, accessToken)
	if err != nil {
		return "", "", nil, 0, err
	}
	if apiErr := apiError("account step3 messages.getCallToken", resp3); apiErr != nil {
		return "", "", nil, 0, apiErr
	}
	callToken, err := extractVKCallsStr(resp3, "response", "token")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("account step3 parse call token: %w", err)
	}
	okBase, err := extractVKCallsStr(resp3, "response", "api_base_url")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("account step3 parse api_base_url: %w", err)
	}
	okEndpoint, err := vkAccountOKEndpoint(okBase)
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("account step3: %w", err)
	}
	turnLog("[VK Account] step3 OK, call token")

	// Step 4: an OK session as this user — the call token rides in session_data,
	// which is what makes the session a signed-in one.
	sessionData, _ := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      uuid.New().String(),
		"client_version": vkAccountAppVersion,
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	resp4, err := post("account step4 auth.anonymLogin", okEndpoint, neturl.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {appKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	}, "")
	if err != nil {
		return "", "", nil, 0, err
	}
	if okErr := vkCallsOKError("account step4 auth.anonymLogin", resp4); okErr != nil {
		return "", "", nil, 0, okErr
	}
	sessionKey, err := extractVKCallsStr(resp4, "session_key")
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("account step4 parse session_key: %w", err)
	}

	// Step 5: join the call by its link — no anonymToken.
	resp5, err := post("account step5 vchat.joinConversationByLink", okEndpoint, neturl.Values{
		"method":          {"vchat.joinConversationByLink"},
		"session_key":     {sessionKey},
		"application_key": {appKey},
		"format":          {"JSON"},
		"joinLink":        {link},
		"isVideo":         {"false"},
		"isAudio":         {"false"},
		"protocolVersion": {"5"},
		"capabilities":    {"2F7F"},
	}, "")
	if err != nil {
		return "", "", nil, 0, err
	}
	if okErr := vkCallsOKError("account step5 vchat.joinConversationByLink", resp5); okErr != nil {
		return "", "", nil, 0, okErr
	}
	user, pass, addrs, lifetime, err := parseVKCallsTurnServer(ctx, resp5)
	if err != nil {
		return "", "", nil, 0, fmt.Errorf("account step5 %w", err)
	}
	turnLog("[VK Account] SUCCESS — TURN urls=%d, lifetime=%ds", len(addrs), lifetime)
	return user, pass, addrs, lifetime, nil
}

// vkAccountOKEndpoint turns messages.getCallToken's api_base_url into the OK
// fb.do endpoint. Only https: the endpoint gets the call token and the session
// key.
func vkAccountOKEndpoint(base string) (string, error) {
	u, err := neturl.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("api_base_url is not an https URL")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(u.Path, "/fb.do") {
		u.Path += "/fb.do"
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}
