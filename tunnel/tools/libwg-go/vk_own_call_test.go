/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
)

// ownCallVK answers web_token and calls.start as VK did for anton48's client;
// starts counts the calls started, and every request is checked for carrying
// the VK session and, on the API, the web token.
type ownCallVK struct {
	t        *testing.T
	webToken string // web_token's answer
	start    string // calls.start's answer
	starts   int
}

func (v *ownCallVK) client() scriptedHTTPClient {
	return scriptedHTTPClient{do: func(r *fhttp.Request) (*fhttp.Response, error) {
		if r.Header.Get("Cookie") != testVKCookie {
			v.t.Errorf("%s without the VK session", r.URL.Host)
		}
		switch {
		case r.URL.Query().Get("act") == "web_token":
			return jsonHTTP(v.webToken), nil
		case r.URL.Path == "/method/calls.start":
			v.starts++
			if r.Header.Get("Authorization") != "Bearer web-token" {
				v.t.Errorf("calls.start without the web token")
			}
			return jsonHTTP(v.start), nil
		}
		v.t.Fatalf("unexpected request %s%s", r.URL.Host, r.URL.Path)
		return nil, nil
	}}
}

const (
	ownCallToken42 = `{"type":"okay","data":{"access_token":"web-token","user_id":42}}`
	ownCallStarted = `{"response":{"join_link":"https://vk.com/call/join/NewCallHash_123","call_id":"c1"}}`
)

// The first sign-in starts a call as the user and names whose it is.
func TestOwnCallStartsACallForTheSignedInUser(t *testing.T) {
	vk := &ownCallVK{t: t, webToken: ownCallToken42, start: ownCallStarted}
	call, created, err := ensureOwnCallVia(context.Background(), testVKCookie, OwnCall{}, vk.client(), Profile{})
	if err != nil || !created || vk.starts != 1 {
		t.Fatalf("created=%v starts=%d err=%v", created, vk.starts, err)
	}
	if call.Link != "https://vk.com/call/join/NewCallHash_123" || call.User != vkUserKey(42) {
		t.Fatalf("call %+v", call)
	}
}

// A sign-in again to the same account keeps its call; another account, or a
// token that names no user, gets a call of its own.
func TestOwnCallKeptPerVKUser(t *testing.T) {
	mine := OwnCall{Link: "https://vk.ru/call/join/OldCallHash", User: vkUserKey(42)}
	for _, tc := range []struct {
		name     string
		webToken string
		known    OwnCall
		keep     bool
	}{
		{"same user", ownCallToken42, mine, true},
		{"another user", `{"type":"okay","data":{"access_token":"web-token","user_id":7}}`, mine, false},
		{"no user named", `{"type":"okay","data":{"access_token":"web-token"}}`, mine, false},
		{"nothing kept", ownCallToken42, OwnCall{}, false},
		{"kept without a link", ownCallToken42, OwnCall{User: vkUserKey(42)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := &ownCallVK{t: t, webToken: tc.webToken, start: ownCallStarted}
			call, created, err := ensureOwnCallVia(context.Background(), testVKCookie, tc.known, vk.client(), Profile{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.keep != (call == tc.known) || created == tc.keep || vk.starts != map[bool]int{true: 0, false: 1}[tc.keep] {
				t.Fatalf("keep=%v: call %+v created=%v starts=%d", tc.keep, call, created, vk.starts)
			}
		})
	}
}

// A session VK no longer accepts, or a closed account, is the same refusal as
// on the credential path; VK saying no to calls.start otherwise is an ordinary
// failure. None of them carries the session or the token.
func TestOwnCallRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, webToken, start string
		rejected, banned      bool
	}{
		{"signed out", `{"type":"error","error_info":"not logged in"}`, ownCallStarted, true, false},
		{"account banned", ownCallToken42, `{"error":{"error_code":18,"error_msg":"User was deleted or banned"}}`, true, true},
		{"token revoked", ownCallToken42, `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, true, false},
		{"no rights", ownCallToken42, `{"error":{"error_code":15,"error_msg":"Access denied"}}`, false, false},
		{"no link", ownCallToken42, `{"response":{"call_id":"c1"}}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := &ownCallVK{t: t, webToken: tc.webToken, start: tc.start}
			call, _, err := ensureOwnCallVia(context.Background(), testVKCookie, OwnCall{}, vk.client(), Profile{})
			if err == nil || call != (OwnCall{}) {
				t.Fatalf("call %+v, err %v", call, err)
			}
			if errors.Is(err, errVKAccountRejected) != tc.rejected || errors.Is(err, errVKAccountBanned) != tc.banned {
				t.Fatalf("rejected=%v banned=%v: %v", errors.Is(err, errVKAccountRejected), errors.Is(err, errVKAccountBanned), err)
			}
			if strings.Contains(err.Error(), "sid") || strings.Contains(err.Error(), "web-token") {
				t.Fatalf("error leaks the session: %v", err)
			}
		})
	}
	if _, _, err := ensureOwnCallVia(context.Background(), "", OwnCall{}, (&ownCallVK{t: t}).client(), Profile{}); !errors.Is(err, errVKAccountRejected) {
		t.Fatalf("no session: %v", err)
	}
}

func TestVKUserKey(t *testing.T) {
	if vkUserKey(0) != "" || vkUserKey(-1) != "" {
		t.Fatal("no user must name nobody")
	}
	if k := vkUserKey(42); len(k) != 16 || k == vkUserKey(43) || strings.Contains(k, "42") {
		t.Fatalf("key %q", k)
	}
}

// The app reads the own call off the top level of the answer, and the refusal
// it acts on by its name.
func TestOwnCallResultJSON(t *testing.T) {
	var got map[string]interface{}
	out := ownCallJSON(ownCallResult{Status: "ok", OwnCall: OwnCall{Link: "L", User: "U"}, Created: true})
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "ok" || got["link"] != "L" || got["user"] != "U" || got["created"] != true {
		t.Fatalf("%s", out)
	}
	for err, want := range map[error]string{
		vkAccountBannedf("calls.start: 18"):   "vk_account_banned",
		vkAccountRejectedf("web_token: none"): "vk_account_rejected",
		errors.New("HTTP 502"):                "",
	} {
		if got := ownCallReason(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}
