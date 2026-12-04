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
	neturl "net/url"
	"strconv"
	"time"

	tlsclient "github.com/kiper292/tls-client"
)

// vk_own_call.go — the signed-in VK user's own call. Once the user has signed
// in to VK, the app starts a call as that user and joins its link instead of
// the config's links (OwnVkCall, TurnProxyManager).
//
// Why a call of one's own: since ~2026-08-03 VK ends a call started by hand in
// a browser the moment its creator leaves, so a link made by hand today dies at
// once, while a call started through the API (calls.start) lives on with nobody
// in it (anton48/vk-turn-proxy-ios VKCallsAPI.swift, its GitHub issue #69). And
// with a sign-in every join is made as the user anyway (vk_account.go): their
// own call keeps them off the links every other user of a config joins.
//
// anton48 gets the token for calls.start from VK's OAuth page (client_id
// 6287487, scope=calls), where the user taps "Continue as …". Here it is the web
// token the credential fetch already mints from the session cookies
// (act=web_token, the same VK web app 6287487), so no screen of its own.
//
// One call per VK user: a sign-in again to the same account keeps the call it
// had (the app hands back the one it keeps, with whose it is), another account
// gets its own.

// OwnCall is the signed-in user's own VK call.
type OwnCall struct {
	// Link — the join link exactly as calls.start returned it.
	Link string `json:"link,omitempty"`
	// User — vkUserKey of the VK user the call was started as.
	User string `json:"user,omitempty"`
}

// vkUserKey names a VK user for OwnCall.User: a one-way digest of the user id,
// "" for none. Enough to tell one account from another; the app keeps no VK
// user id of its own.
func vkUserKey(uid int64) string {
	if uid <= 0 {
		return ""
	}
	sum := sha256.Sum256([]byte("wgkeybot vk user\x00" + strconv.FormatInt(uid, 10)))
	return hex.EncodeToString(sum[:8])
}

// ensureOwnCallVia returns the own call of the user signed in with cookie:
// known, when it is that user's call, or a new one (created == true).
func ensureOwnCallVia(ctx context.Context, cookie string, known OwnCall, client tlsclient.HttpClient, profile Profile) (call OwnCall, created bool, err error) {
	if cookie == "" {
		return OwnCall{}, false, vkAccountRejectedf("no VK session")
	}
	api := vkAccountAPI{ctx: ctx, cookie: cookie, client: client, profile: profile}

	token, uid, err := api.webToken("own call web_token")
	if err != nil {
		return OwnCall{}, false, err
	}
	user := vkUserKey(uid)
	if user != "" && known.User == user && joinHash(known.Link) != "" {
		turnLog("[VK Own call] kept: the call this VK user already has")
		return known, false, nil
	}

	resp, err := api.post("own call calls.start", "https://api."+vkAccountHost+"/method/calls.start",
		neturl.Values{"v": {vkAccountAPIVersion}}, token)
	if err != nil {
		return OwnCall{}, false, err
	}
	if apiErr := vkAccountAPIError("own call calls.start", resp); apiErr != nil {
		return OwnCall{}, false, apiErr
	}
	link, _ := extractVKCallsStr(resp, "response", "join_link")
	if joinHash(link) == "" {
		return OwnCall{}, false, fmt.Errorf("own call calls.start: no join_link in the answer")
	}
	// The link lets anyone into the call: not in the log.
	turnLog("[VK Own call] created (user id %s)", map[bool]string{true: "set", false: "missing"}[user != ""])
	return OwnCall{Link: link, User: user}, true, nil
}

// ownCallTimeout bounds wgEnsureOwnVkCall: two VK requests, each on the
// client's own 20 s, and a connect may wait for them.
var ownCallTimeout = 45 * time.Second

// ownCallResult goes back to the app as JSON.
type ownCallResult struct {
	Status string `json:"status"` // "ok" | "error"
	OwnCall
	Created bool   `json:"created,omitempty"`
	Message string `json:"message,omitempty"`
	// Reason — "vk_account_rejected" (VK no longer takes the session),
	// "vk_account_banned" (the account is closed), "" for the rest.
	Reason string `json:"reason,omitempty"`
}

func ownCallJSON(r ownCallResult) string {
	out, err := json.Marshal(r)
	if err != nil {
		return `{"status":"error","message":"marshal failed"}`
	}
	return string(out)
}

// ownCallReason names an account refusal for the app; "" for the rest.
func ownCallReason(err error) string {
	switch {
	case errors.Is(err, errVKAccountBanned):
		return "vk_account_banned"
	case errors.Is(err, errVKAccountRejected):
		return "vk_account_rejected"
	}
	return ""
}

// ensureOwnCall is wgEnsureOwnVkCall on Go strings. Like the link check it may
// run with the tunnel up or down: its dials are protected only while a
// VpnService is registered (withProtectIfService). As the browser the user
// signed in with (vkAccountIdentity of userAgent), the credential fetch's.
func ensureOwnCall(cookie, userAgent string, known OwnCall) string {
	client, profile, _, err := newVKAccountClient(linkCheckDialCounting, userAgent)
	if err == nil && client == nil {
		client, profile, _, err = newVKAPIClientDialing(linkCheckDialCounting)
	}
	if err != nil {
		return ownCallJSON(ownCallResult{Status: "error", Message: err.Error()})
	}
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(withProtectIfService(context.Background()), ownCallTimeout)
	defer cancel()
	call, created, err := ensureOwnCallVia(ctx, cookie, known, client, profile)
	if err != nil {
		turnLog("[VK Own call] failed: %v", err)
		return ownCallJSON(ownCallResult{Status: "error", Message: err.Error(), Reason: ownCallReason(err)})
	}
	return ownCallJSON(ownCallResult{Status: "ok", OwnCall: call, Created: created})
}

// wgEnsureOwnVkCall returns the own call of the user signed in with the VK
// session cookieC from the WebView userAgentC — the one the app keeps
// (knownLinkC, knownUserC) when it is that user's, otherwise a new one — as
// JSON {status, link, user, created, message, reason}; the caller frees the
// string. Blocking for up to ownCallTimeout: never on the main thread.
//
//export wgEnsureOwnVkCall
func wgEnsureOwnVkCall(cookieC, userAgentC, knownLinkC, knownUserC *C.char) *C.char {
	known := OwnCall{Link: C.GoString(knownLinkC), User: C.GoString(knownUserC)}
	return C.CString(ensureOwnCall(C.GoString(cookieC), C.GoString(userAgentC), known))
}
