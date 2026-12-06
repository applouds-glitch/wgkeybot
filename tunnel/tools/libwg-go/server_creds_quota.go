/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// A 486 on our server's credential that our own allocations explain does not
// cost the user another credential.
//
// A 486 used to rotate any credential it came on once the credential was a
// minute old or had carried an allocation (refreshGroupCreds; the breaker in
// quota_breaker.go only holds fresh, untouched ones). With VK's credentials
// that is a trip to VK. With our server's it is one of the few the server
// gives a device a day (the bot's turn_quota.py: ten in 24 h by default), and
// they ran out. Field logs of 2026-12-04/05, three phones on berlin and berlin2
// while VK's relays could not reach those nodes:
//   - every stream failed its data-plane handshake within 2 s and allocated
//     again, 50-70 allocations a minute per start; on one phone fourteen
//     landed on one relay within 5 s and the fifteenth drew a 486, seven
//     seconds after the credential was fetched;
//   - a phone rebooted twice and the app was swiped away twice in the middle
//     of a start; the next process loaded the credential from disk, drew a 486
//     from a relay the dead one had filled, and rotated it — at 00:16 the
//     server answered 429 "daily limit", and the user was told our server was
//     not giving out access, which was not the fault.
// Each of those 486s came from a relay holding allocations of ours on the same
// credential, and each new credential filled up the same way, the node behind
// the relays being as silent for it as for the old one.
//
// A server credential is the device's alone: turn-mintd hands each credential
// out once. A 486 on it from a relay where the book holds allocations of ours
// — live, ghosts under a mark (a lost network, a release that did not go out,
// a credential read back from an earlier process's file), or released less
// than an allocation lifetime ago, VK being seen to count a released one a
// while longer — is our own quota, and it frees itself within that lifetime.
// So the credential is kept: the worker sits out the quota cooldown on it, and
// the attempt order already takes the streams to the relays with room. A 486
// from a relay where the book holds nothing of ours still rotates it, as do
// 401s: that is not something waiting would cure.
//
// What VK counts is the account, not the credential. A TURN username is
// "expiry:account" (vkAccountOf), and the server hands out more than one
// credential of the same account over a day. Seen live on 2026-12-05 19:03 MSK
// on the Pixel: the config moved to berlin2, the new link fetched a credential
// of the same account with another expiry, and it drew a 486 on a relay where
// the earlier one's ghosts sat (a process killed over UDP four minutes
// before), while in the same minute, from the same address, a credential of
// another account allocated on that relay at once. The book, keyed by
// username, held nothing for the new one, and it was rotated. So the book is
// read by account: allocations of any of our credentials of the same account
// on the relay explain its 486.
//
// VK's credentials keep their rotation: a fresh identity is the known cure for
// a quota full of ghosts there, and the trip costs no daily allowance.

// serverQuotaSayEvery spaces the line that says a credential was kept: ten
// workers come back with the same 486 within a second.
const serverQuotaSayEvery = 30 * time.Second

var serverQuotaSaid = struct {
	sync.Mutex
	at map[string]time.Time
}{at: map[string]time.Time{}}

// keepServerCredsOnQuota reports whether err, the outcome of an attempt on
// user's credential over addrs, is a 486 that must not rotate the credential:
// this start's credentials come from our server, and every relay that answered
// 486 holds allocations of ours on it (ourAllocationsExplainQuota). why says
// what the book holds on the first of them. A VK Teams guest's credential
// (vk_teams.go), which a start on our server's comes by first, rotates like
// VK's: another guest costs the server nothing.
func keepServerCredsOnQuota(err error, user string, addrs []string, now time.Time) (why string, keep bool) {
	if _, ok := serverCredsSource(); !ok || isTeamsCred(user) {
		return "", false
	}
	return ourAllocationsExplainQuota(err, user, addrs, now)
}

// ourAllocationsExplainQuota reports whether err is a 486 every relay that
// answered it holds allocations of ours on user's VK account by the book, on
// this credential or another of the account's: live, ghosts under a mark in
// force, or a release that went out less than orphanedAllocationLifetime ago.
// An error that does not say which relay answered 486 is read as all of addrs
// having done so (quotaAnsweredBy), so all of them must hold ours.
func ourAllocationsExplainQuota(err error, user string, addrs []string, now time.Time) (why string, ok bool) {
	if err == nil || !isQuotaError(err) {
		return "", false
	}
	answers := quotaAnsweredBy(err, addrs)
	if len(answers) == 0 {
		return "", false
	}
	allocationBook.Lock()
	defer allocationBook.Unlock()
	for i, answer := range answers {
		held, ok := accountHeldLocked(user, answer.addr, now)
		if !ok {
			return "", false
		}
		if i == 0 {
			why = answer.addr + ": " + held
		}
	}
	return why, true
}

// vkAccountOf is the VK account a TURN username counts against: VK's
// usernames are "expiry:account". One without the colon is its own account.
func vkAccountOf(user string) string {
	if _, account, ok := strings.Cut(user, ":"); ok && account != "" {
		return account
	}
	return user
}

// accountHeldLocked says what the book holds of user's account on relay, over
// all of its credentials: live allocations, else ghosts under a mark in force,
// else a release less than orphanedAllocationLifetime ago. When all of it is
// on credentials other than user, the line says so. allocationBook is held.
func accountHeldLocked(user, relay string, now time.Time) (string, bool) {
	account := vkAccountOf(user)
	ours := func(key relayIdentity) bool {
		return key.relay == relay && vkAccountOf(key.user) == account
	}
	elsewhere := func(other bool) string {
		if other {
			return " on another credential of the same VK account"
		}
		return ""
	}

	live, liveOther := 0, true
	for key, n := range allocationBook.live {
		if n > 0 && ours(key) {
			live += n
			liveOther = liveOther && key.user != user
		}
	}
	if live > 0 {
		return fmt.Sprintf("%d live", live) + elsewhere(liveOther), true
	}

	ghosts, ghostOther := 0, true
	var till time.Time
	for key, t := range allocationBook.orphanedTill {
		if ours(key) && now.Before(t) {
			ghosts += allocationBook.orphans[key]
			if t.After(till) {
				till = t
			}
			ghostOther = ghostOther && key.user != user
		}
	}
	if !till.IsZero() {
		return fmt.Sprintf("%d ghost(s) for %v more", ghosts, till.Sub(now).Round(time.Second)) + elsewhere(ghostOther), true
	}

	var released time.Time
	releasedOther := true
	for key, at := range allocationBook.releasedAt {
		if ours(key) && now.Sub(at) < orphanedAllocationLifetime && at.After(released) {
			released, releasedOther = at, key.user != user
		}
	}
	if !released.IsZero() {
		return fmt.Sprintf("released %v ago", max(now.Sub(released), 0).Round(time.Second)) + elsewhere(releasedOther), true
	}
	return "", false
}

// noteServerCredsKept logs, at most once per serverQuotaSayEvery and
// credential, that a 486 on it was taken as our own quota.
func noteServerCredsKept(stream int, user, why string, now time.Time) {
	serverQuotaSaid.Lock()
	last, said := serverQuotaSaid.at[user]
	say := !said || now.Sub(last) >= serverQuotaSayEvery
	if say {
		serverQuotaSaid.at[user] = now
	}
	serverQuotaSaid.Unlock()
	if say {
		turnLog("[WORKER %d] 486 on our server's creds %s from relays holding our own allocations (%s) — keeping the creds: they free themselves within %v, and the server gives few a day",
			stream, credsTag(user), why, orphanedAllocationLifetime)
	}
}
