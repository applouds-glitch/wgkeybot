/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TurnCredentials stores cached TURN credentials. A slot's are also kept on
// disk, to outlive the process (turn_creds_store.go).
type TurnCredentials struct {
	Username    string
	Password    string
	ServerAddrs []string
	ExpiresAt   time.Time
	FetchedAt   time.Time
	Link        string
}

// StreamCredentialsCache holds credentials for a group of streams sharing one cache slot.
type StreamCredentialsCache struct {
	creds TurnCredentials
	mutex sync.RWMutex

	// refreshMu guards lastRefresh, the throttle's clock in refreshGroupCreds
	// (taken there inside mutex, never the other way round).
	refreshMu   sync.Mutex
	lastRefresh time.Time // guarded by refreshMu
}

const (
	// credentialLifetime is the fallback TTL used when the VK API reports no
	// lifetime of its own — which is what it always does in practice
	// (api_ttl=0s in every "Credentials … cached for" log line) — and the
	// username carries no expiry stamp either (credentialExpiryFromUsername).
	// It is deliberately generous: guessing low is the expensive mistake.
	// A stream that dies after more than one TTL forces a full four-step VK
	// re-auth even though the credential is demonstrably still good (logs show
	// cache slots living 46m and 3h between fetches), and every extra VK
	// request is captcha exposure. Guessing high costs one Allocate that comes
	// back "error 401: Unauthorized" — classifyCredError matches it,
	// refreshGroupCreds force-expires the slot, and the worker's sub-second
	// retry fetches a fresh credential. Bounded downside, so prefer the long
	// TTL and let the error path drive the re-fetch.
	credentialLifetime = 60 * time.Minute
	cacheSafetyMargin  = 60 * time.Second
	// credentialExpiryBuffer is subtracted from the expiry VK stamps into the
	// TURN username (see credentialExpiryFromUsername). pion refreshes every
	// allocation at half its lifetime, so a credential that expires mid-session
	// costs a 401 on that refresh, a stream restart and a VK trip; stop handing
	// it out well before that. VK's usernames carry an expiry hours away, so the
	// buffer costs nothing in practice.
	credentialExpiryBuffer = 15 * time.Minute
	// credRefreshThrottle is the minimum gap between error-driven credential
	// re-fetches for one cache slot. The first worker in a slot that hits an
	// auth/quota error force-expires the slot; siblings that fail within this
	// window reuse the freshly fetched credential instead of stampeding VK.
	credRefreshThrottle = 15 * time.Second
)

// streamsPerCred is the configured capacity of one credential group. Groups
// may be smaller; fetchCreds still maps groupID*streamsPerCred back to groupID.
// It is also the default group size in StartTunnelGroups.
//
// Stored atomically because wgTurnProxyStart writes it for the session it is
// starting while workers of the previous session — cancelled, but not yet
// drained — are still reading it through getCacheID/fetchCreds. As a plain int
// that is a data race, and a torn or stale read sends a departing worker to the
// wrong cache slot.
var streamsPerCred atomic.Int64

func init() { streamsPerCred.Store(4) }

func streamsPerCredValue() int { return int(streamsPerCred.Load()) }

func setStreamsPerCred(n int) {
	if n < 1 {
		n = 1
	}
	streamsPerCred.Store(int64(n))
}

// getCacheID maps a stream ID to its shared credential cache slot.
func getCacheID(streamID int) int {
	return streamID / streamsPerCredValue()
}

var credentialsStore = struct {
	mu     sync.RWMutex
	caches map[int]*StreamCredentialsCache
}{
	caches: make(map[int]*StreamCredentialsCache),
}

func getStreamCache(streamID int) *StreamCredentialsCache {
	cacheID := getCacheID(streamID)

	credentialsStore.mu.RLock()
	cache, exists := credentialsStore.caches[cacheID]
	credentialsStore.mu.RUnlock()
	if exists {
		return cache
	}

	credentialsStore.mu.Lock()
	defer credentialsStore.mu.Unlock()
	if cache, exists = credentialsStore.caches[cacheID]; exists {
		return cache
	}
	cache = &StreamCredentialsCache{}
	credentialsStore.caches[cacheID] = cache
	return cache
}

// droppedCreds is every TURN username this process has dropped
// (invalidateAllCaches). A credential the file still holds under one of them
// is not taken back (adoptStoredCreds). Process memory, as the drop itself is.
var droppedCreds = struct {
	sync.Mutex
	users map[string]bool
}{users: map[string]bool{}}

// wasDropped reports whether c is an identity this process has dropped.
func wasDropped(c TurnCredentials) bool {
	if c.Username == "" {
		return false
	}
	droppedCreds.Lock()
	defer droppedCreds.Unlock()
	return droppedCreds.users[c.Username]
}

// invalidateAllCaches clears all credential caches, so the next fetch in every
// group goes to VK for a new identity (see wgTurnDropCredentials).
//
// The file is cleared too, but that alone did not keep the identity from
// coming back: a write that failed leaves the old file in place (saveTurnCreds
// only logs it), and a fetch that put its credential in the slot just before
// the drop and wrote the file just after puts it back on disk. Either way the
// next start read the dropped identity from disk, and the handshake watchdog's
// second step — new credentials — did nothing at all (Codex review, 23.10). So
// the identities the drop is for are named and kept: those the file was last
// written with (the mirror), those the file itself holds, and those the slots
// hold — not a time, which the wall clock can step past either way and the file
// keeps to the millisecond. The file's own, because the mirror only says what
// the last write was for: a slot that moved from A to B whose write of B
// failed leaves A in the file, and a clear that fails too would hand A to the
// next start (Codex review, 23.10). A fetch under way at the drop brings a
// username it has not named, a new identity, and is taken. A slot whose lock
// is held is fetching or serving a hit, and what it holds the mirror names.
func invalidateAllCaches() {
	credentialsStore.mu.Lock()
	old := credentialsStore.caches
	credentialsStore.caches = make(map[int]*StreamCredentialsCache)
	credentialsStore.mu.Unlock()

	mode, account, mirror := turnCredsOnDisk.snapshot()
	var users []string
	for _, c := range mirror {
		users = append(users, c.Username)
	}
	if path := turnCredsPath(); path != "" {
		// Before the clear below rewrites it. Unreadable, it holds nothing
		// the next start could take either.
		if onDisk, err := readTurnCreds(path, mode, account, time.Now()); err == nil {
			for _, c := range onDisk {
				users = append(users, c.Username)
			}
		}
	}
	for _, cache := range old {
		if cache.mutex.TryRLock() {
			users = append(users, cache.creds.Username)
			cache.mutex.RUnlock()
		}
	}
	droppedCreds.Lock()
	for _, u := range users {
		if u != "" {
			droppedCreds.users[u] = true
		}
	}
	droppedCreds.Unlock()

	// On disk as well: the new identity is wanted after the process's death too.
	clearSlotCreds()
	saveTurnCreds(time.Now())
	turnLog("[Auth] All credential caches cleared (streamsPerCred=%d)", streamsPerCredValue())
}

// expireCredsLocked force-expires the slot, so that the next getCredsCached goes
// back to the VK API, and says how long its credential had lived; cache.mutex is
// held for writing. The slot is kept, not deleted (unlike invalidateAllCaches):
// the same *StreamCredentialsCache means its mutex still single-flights the
// re-fetch across the group's workers — the first re-fetches, the rest get a
// cache hit.
func expireCredsLocked(cache *StreamCredentialsCache) time.Duration {
	var lived time.Duration
	if !cache.creds.FetchedAt.IsZero() {
		lived = time.Since(cache.creds.FetchedAt).Round(time.Second)
	}
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	return lived
}

// refreshGroupCreds is the error-driven re-fetch entry point used by workers:
// the TURN server has rejected an allocation made with user (stale/401/486),
// so the group's slot is force-expired and the next getCredsCached goes to VK —
// if user is what the slot holds.
//
// It used to expire whatever the slot held. The rejections of one credential do
// not arrive together: a worker's attempt can end many seconds after its
// siblings' (a fallback Allocate queued behind a silent relay, a session that
// outlived the rotation), and the slot's lock is held across the whole fetch —
// a VK round trip, or a captcha ladder of minutes — so a rejection of the OLD
// credential would wait that out here and then expire the NEW one it had just
// produced: another trip to VK, right after a captcha, for a credential nobody
// had refused. The throttle below only covered the first credRefreshThrottle of
// it. Now a rejection of a username the slot no longer holds changes nothing,
// not even the throttle's clock. The username is all that tells one credential
// from the next; VK's carry a timestamp and have not been seen to repeat, and if
// one did, this would act on it as it always used to.
//
// The throttle stays for what it is still needed for: a fresh credential that is
// refused at once as well (a quota that is simply full) is rotated at most once
// per credRefreshThrottle, however many workers report it.
func refreshGroupCreds(groupID int, user string) {
	cache := getStreamCache(groupID * streamsPerCredValue())

	// The comparison and the expiry under one hold of the lock: checked apart,
	// a fetch could land between them.
	cache.mutex.Lock()
	defer cache.mutex.Unlock()

	if cache.creds.Username != user {
		turnLog("[Auth] Group %d: the rejected credential %s is already replaced — nothing to refresh", groupID, credsTag(user))
		return
	}

	cache.refreshMu.Lock()
	if !cache.lastRefresh.IsZero() && time.Since(cache.lastRefresh) < credRefreshThrottle {
		ago := time.Since(cache.lastRefresh).Round(time.Second)
		cache.refreshMu.Unlock()
		turnLog("[Auth] Group %d creds refreshed %v ago — skipping re-fetch", groupID, ago)
		return
	}
	cache.lastRefresh = time.Now()
	cache.refreshMu.Unlock()

	lived := expireCredsLocked(cache)
	// The file no longer offers the rejected credential to the next process.
	noteSlotCreds(groupID, cache.creds)
	saveTurnCreds(time.Now())
	turnLog("[Auth] Credential cache for group %d force-expired (lived %v)", groupID, lived)
}

// credsReplaced reports whether user is no longer the group's credential: its
// slot has been force-expired, has expired, or already holds another one.
//
// A slot whose lock is taken reads as replaced without waiting for it. The lock
// is held across a whole fetch — a VK round trip, or a captcha ladder that can
// run for minutes — and a fetch only runs for a slot that is being replaced.
// The other holders are a sibling's cache hit and refreshGroupCreds, for
// microseconds; losing that race costs one fast retry on the same credential,
// whose 486 then reads correctly.
func credsReplaced(groupID int, user string) bool {
	cache := getStreamCache(groupID * streamsPerCredValue())
	if !cache.mutex.TryRLock() {
		return true
	}
	defer cache.mutex.RUnlock()
	return cache.creds.Username != user || !time.Now().Before(cache.creds.ExpiresAt)
}

// credsServeFor reports whether the group's slot would serve user to a fetch
// made any time before until: it holds user and expires after that. A slot whose
// lock is taken — a fetch running — does not, as in credsReplaced.
//
// The return to the extras asks it before it closes a healthy session
// (relay_return.go): the session's redial fetches its credential anew, and from
// a slot gone empty that is a trip to VK which may end in no credential at all.
func credsServeFor(groupID int, user string, until time.Time) bool {
	cache := getStreamCache(groupID * streamsPerCredValue())
	if !cache.mutex.TryRLock() {
		return false
	}
	defer cache.mutex.RUnlock()
	return user != "" && cache.creds.Username == user && until.Before(cache.creds.ExpiresAt)
}

// cacheMissReason says, for the log, why the slot's previous credential could not
// serve link. A slot is missed not only when it expires but also when the
// group's link has changed, and then its expiry still lies ahead — which the
// log used to print as "expired -58m20s ago".
func cacheMissReason(prev TurnCredentials, link string, now time.Time) string {
	lived := now.Sub(prev.FetchedAt).Round(time.Second)
	if prev.Link != link {
		return fmt.Sprintf("cached creds are for another link (lived %v)", lived)
	}
	return fmt.Sprintf("previous creds lived %v (expired %v ago)", lived, now.Sub(prev.ExpiresAt).Round(time.Second))
}

// fetchFunc is the raw credential retrieval function (no cache logic).
// Returns (username, password, serverAddr, lifetimeSecs, error).
type fetchFunc func(ctx context.Context, link string) (string, string, []string, int, error)

// getCredsFunc is the credential function type used by WorkerGroup via globalGetCreds.
type getCredsFunc func(context.Context, string, int) (string, string, []string, error)

// getCredsCached checks cache, then calls fn directly. The per-slot cache.mutex
// serialises concurrent misses for the same slot (single-flight: the first
// caller fetches, the rest get a cache hit), and vkSemaphore bounds VK API
// concurrency across slots — taken here, on a miss and under the slot's lock,
// and nowhere else (see below). Uses the TTL returned by the fetch function to
// set ExpiresAt, capped at defaultCycleSecs.
func getCredsCached(ctx context.Context, link string, streamID int, fn fetchFunc) (string, string, []string, error) {
	cache := getStreamCache(streamID)
	cacheID := getCacheID(streamID)

	cache.mutex.Lock()
	defer cache.mutex.Unlock()

	// A hit is not logged: every stream of the group takes one on every
	// reconnect, and the dial line names the credential it got.
	if cache.creds.Link == link && time.Now().Before(cache.creds.ExpiresAt) {
		return cache.creds.Username, cache.creds.Password, cache.creds.ServerAddrs, nil
	}
	// A worker that waited on the lock above for a fetch the stop cancelled
	// finds the slot as empty as before, and used to announce a fetch it never
	// made: a stop during a fetch left one "cache miss, fetching..." per waiting
	// stream (field log 23.10: eight).
	if ctx.Err() != nil {
		return "", "", nil, ctx.Err()
	}

	// Named by its group: streamID is groupID*streamsPerCred (fetchCreds) — the
	// first stream of a full-capacity group, and with the smaller groups of
	// groupStreamCounts a stream that does not exist.
	if !cache.creds.FetchedAt.IsZero() {
		turnLog("[Auth] Group %d: cache miss — %s, fetching...",
			cacheID, cacheMissReason(cache.creds, link, time.Now()))
	} else {
		turnLog("[Auth] Group %d: cache miss, fetching...", cacheID)
	}

	// What vkSemaphore bounds is a request to VK, so it is taken for this one
	// and not around the lookup above. Held around every lookup — runWorker and
	// the prefetch used to take it before calling in — a cache hit queued behind
	// whoever held the two tokens: a slot whose VK fetch can run for minutes and
	// a sibling of that slot waiting on its lock were both, and every worker of
	// every other group then waited that fetch out before it
	// could read a credential of its own that was good all along. Taken under
	// the slot's lock, never the other way round: the lock is what makes the
	// rest of the slot's workers wait for this fetch instead of making their
	// own, and holding no token while they wait is the point.
	select {
	case vkSemaphore <- struct{}{}:
	case <-ctx.Done():
		return "", "", nil, ctx.Err()
	}
	if ctx.Err() != nil { // both were ready, and select picked the token
		<-vkSemaphore
		return "", "", nil, ctx.Err()
	}
	user, pass, addrs, lifetimeSecs, err := fn(ctx, link)
	<-vkSemaphore
	if err != nil {
		return "", "", nil, err
	}

	// Compute ExpiresAt from the real API lifetime, else from the expiry VK
	// stamps into the username; fall back to credentialLifetime.
	expiry := time.Now().Add(credentialLifetime - cacheSafetyMargin)
	if lifetimeSecs > int(cacheSafetyMargin.Seconds()) {
		d := time.Duration(lifetimeSecs)*time.Second - cacheSafetyMargin
		if d > time.Duration(defaultCycleSecs)*time.Second {
			d = time.Duration(defaultCycleSecs) * time.Second
		}
		expiry = time.Now().Add(d)
	} else if until, ok := credentialExpiryFromUsername(user); ok {
		expiry = credentialCacheExpiry(until, time.Now())
	}

	cache.creds = TurnCredentials{
		Username:    user,
		Password:    pass,
		ServerAddrs: addrs,
		ExpiresAt:   expiry,
		FetchedAt:   time.Now(),
		Link:        link,
	}
	// Written with the slot's lock held: once per trip to VK, with the group's
	// other workers waiting on that trip anyway (turn_creds_store.go).
	noteSlotCreds(cacheID, cache.creds)
	saveTurnCreds(time.Now())
	// A lifetime, not a wall-clock time: Go on Android formats in UTC, while
	// logcat stamps the line in local time, so "until 04:55" on a line stamped
	// 06:56 read as creds that had expired two hours ago.
	turnLog("[STREAM %d] Credentials %s cached for %v (cache=%d, api_ttl=%ds)",
		streamID, credsTag(user), time.Until(cache.creds.ExpiresAt).Round(time.Second), cacheID, lifetimeSecs)
	return user, pass, addrs, nil
}

// credentialExpiryFromUsername reads the expiry VK's TURN REST service stamps
// into the username: "<unix seconds>:<key id>" (draft-uberti-behave-turn-rest).
// VK's JSON never reports a lifetime (api_ttl=0s in every log line), so this
// stamp is the only statement VK makes about how long the credential lives —
// typically hours, against the one-hour guess credentialLifetime falls back
// to. Every hour shaved off a good credential is one more VK round trip, and
// every VK round trip is captcha exposure. A username without the stamp, or
// with an unparsable one, simply reports false and the fallback applies.
func credentialExpiryFromUsername(username string) (time.Time, bool) {
	stamp, _, found := strings.Cut(username, ":")
	if !found || stamp == "" {
		return time.Time{}, false
	}
	secs, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || secs <= 0 {
		return time.Time{}, false
	}
	return time.Unix(secs, 0), true
}

// credentialCacheExpiry turns the stamped expiry into a cache deadline: the
// stamp minus credentialExpiryBuffer, never beyond defaultCycleSecs, and never
// before now. A stamp already inside the buffer is not a reason to refuse the
// credential — the relay still takes it, and a 401 on the next attempt is the
// cheap, bounded outcome the fallback TTL already accepts — so such a
// credential is cached for the ordinary fallback lifetime instead.
func credentialCacheExpiry(until, now time.Time) time.Time {
	expiry := until.Add(-credentialExpiryBuffer)
	if cap := now.Add(time.Duration(defaultCycleSecs) * time.Second); expiry.After(cap) {
		expiry = cap
	}
	if !expiry.After(now) {
		return now.Add(credentialLifetime - cacheSafetyMargin)
	}
	return expiry
}
