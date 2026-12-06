/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"errors"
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
	// ExpiresAt is when the slot stops serving the credential and goes for its
	// successor; for a source that states the end (ValidUntil), well before it.
	ExpiresAt time.Time
	// ValidUntil is the end the source itself states — our server's expires_at
	// (credsDeadlines). Zero when it states none, as VK does. Until it, a
	// credential whose successor could not be had is still served
	// (keepCredsOnFailure).
	ValidUntil time.Time
	FetchedAt  time.Time
	Link       string
	// Origin is where it came from (cred_origin.go): a VK Teams guest, our
	// server, or VK ("").
	Origin string
}

// StreamCredentialsCache holds credentials for a group of streams sharing one cache slot.
type StreamCredentialsCache struct {
	creds TurnCredentials
	mutex sync.RWMutex

	// refreshMu guards lastRefresh, the throttle's clock in refreshGroupCreds
	// (taken there inside mutex, never the other way round).
	refreshMu   sync.Mutex
	lastRefresh time.Time // guarded by refreshMu

	// keptTries counts the fetches in a row that found no successor for a
	// credential the slot kept serving (keepCredsOnFailure); guarded by mutex.
	keptTries int

	// failure is the slot's last failed fetch, until one succeeds; guarded by
	// mutex.
	failure credFailure
}

// credFailure is a slot's memory of its last failed fetch: what it failed with,
// and when the group may go to VK again. Until then getCredsCached hands the
// error to every worker of the group that comes for a credential, without a
// trip of its own (slotFetchError).
//
// The slot's lock single-flighted the fetch, but not its failure: every worker
// that had waited on the lock found the slot as empty as before, made its own
// trip, and then waited on a backoff of its own. Ten streams in one group, ten
// trips per round — and, signed in to a VK account, ten joins as the account,
// each five requests (vk_account.go). Pixel, 2026-12-03, an OK join error
// nothing classified: 34 joins in 30 s, one every 1.2 s, which is what a bot
// looks like to VK and a ban risk for the user's account.
//
// The window is the backoff itself — credRetryDelay on the slot's streak, 30 s
// up to 5 min, the cadence one worker kept before — so the group makes one trip
// per step, however many streams it has. A window shorter than the backoff
// would let a worker arriving in between go to VK on its own after all.
//
// Only a failure that a retry may fix is remembered. Not a terminal one
// (isTerminalCredError: the workers give up on it), not a captcha (its global
// lockout already paces every group: bumpCaptchaLockout), not one with no
// network at all (the workers park, and fetch when it comes back:
// waitForNetwork), not a stop. And the memory holds only while the fetch's own
// circumstances do: the same link, the same start (credFailureEpoch) and the
// same network (networkStamp) — a failure on the network left behind says
// nothing about the next one, and the first worker there goes to VK.
type credFailure struct {
	err      error
	link     string
	streak   int // failed fetches in a row, in this start
	failedAt time.Time
	retryAt  time.Time    // the slot's next trip to VK, not before
	epoch    uint64       // credFailureEpoch when the fetch began
	network  networkStamp // the network the fetch began on
}

// credFailureEpoch is moved by forgetCredFailures: a memory of another epoch
// holds nothing back.
var credFailureEpoch atomic.Uint64

// forgetCredFailures lets every slot's next fetch go to VK, whatever failed
// before. Without the slots' locks: a lock is held across a whole fetch, a
// captcha ladder of minutes, and a fetch that began before this carries the
// epoch before, so its failure is forgotten too.
func forgetCredFailures() { credFailureEpoch.Add(1) }

// holds reports whether the slot's memory keeps a fetch for link from VK now.
func (f credFailure) holds(link string, now time.Time) bool {
	return f.err != nil && f.link == link && f.epoch == credFailureEpoch.Load() &&
		now.Before(f.retryAt) && f.network.same(currentNetworkStamp())
}

// rememberCredFailure reports whether a fetch that failed with err goes into
// the slot's memory (credFailure says which do).
func rememberCredFailure(ctx context.Context, err error) bool {
	return ctx.Err() == nil && isNetworkAvailable() && !isTerminalCredError(err) &&
		!errors.Is(err, errCaptchaUnsolved) && !errors.Is(err, errCaptchaLockout)
}

// slotFetchError is a fetch's failure as the slot's memory hands it out: the
// fetch's own error, and when the group's next trip is due.
type slotFetchError struct {
	err      error
	streak   int
	failedAt time.Time
	retryAt  time.Time
	shared   bool // the caller made no trip: the group's last fetch failed
}

func (e *slotFetchError) Error() string { return e.err.Error() }
func (e *slotFetchError) Unwrap() error { return e.err }

func (f credFailure) handOut(shared bool) *slotFetchError {
	return &slotFetchError{err: f.err, streak: f.streak, failedAt: f.failedAt, retryAt: f.retryAt, shared: shared}
}

// nextCredFailure is the slot's memory after a fetch for link that began in
// epoch on network failed with err, prev being the memory before it. The streak
// goes on from prev's in the same start and for the same link, even across a
// network change: that only lets one trip through early, and a VK that keeps
// refusing keeps its backoff growing.
func nextCredFailure(prev credFailure, err error, link string, epoch uint64, network networkStamp, now time.Time) credFailure {
	streak := 1
	if prev.err != nil && prev.link == link && prev.epoch == epoch {
		streak = prev.streak + 1
	}
	return credFailure{
		err:      err,
		link:     link,
		streak:   streak,
		failedAt: now,
		retryAt:  now.Add(credRetryDelay(streak)),
		epoch:    epoch,
		network:  network,
	}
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
	// A refused credential is not kept for want of a successor either.
	cache.creds.ValidUntil = time.Time{}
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
	if now.Before(prev.ValidUntil) {
		return fmt.Sprintf("previous creds lived %v, due for a successor (good for %v more)", lived, prev.ValidUntil.Sub(now).Round(time.Second))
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
// caller fetches, the rest get a cache hit — or, if the fetch failed, its
// failure until the slot's next trip is due: credFailure), and vkSemaphore
// bounds VK API concurrency across slots — taken here, on a miss and under the
// slot's lock, and nowhere else (see below). Uses the TTL returned by the fetch
// function to set ExpiresAt, capped at defaultCycleSecs.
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
	// The group's last fetch failed and its next trip is not due: this worker
	// gets that failure back rather than making a trip of its own, most of all
	// a worker that waited on the lock above for that very fetch (credFailure).
	if cache.failure.holds(link, time.Now()) {
		return "", "", nil, cache.failure.handOut(true)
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
	epoch, network := credFailureEpoch.Load(), currentNetworkStamp()
	user, pass, addrs, lifetimeSecs, err := fn(ctx, link)
	<-vkSemaphore
	if err != nil {
		now := time.Now()
		// A successor our server could not give: the credential in hand is
		// served on until its end (keepCredsOnFailure), and nothing failed as
		// far as the group's workers are concerned.
		if next, ok := keepCredsOnFailure(cache.creds, link, err, cache.keptTries, now); ok {
			cache.keptTries++
			cache.creds.ExpiresAt = next
			noteSlotCreds(cacheID, cache.creds)
			saveTurnCreds(now)
			turnLog("[Auth] Group %d: no successor for %s (%v) — keeping it, good for %v more; next try in %v",
				cacheID, credsTag(cache.creds.Username), err,
				cache.creds.ValidUntil.Sub(now).Round(time.Second), next.Sub(now).Round(time.Second))
			return cache.creds.Username, cache.creds.Password, cache.creds.ServerAddrs, nil
		}
		if !rememberCredFailure(ctx, err) {
			return "", "", nil, err
		}
		cache.failure = nextCredFailure(cache.failure, err, link, epoch, network, now)
		return "", "", nil, cache.failure.handOut(false)
	}
	cache.keptTries = 0
	cache.failure = credFailure{}

	expiry, valid := credsDeadlines(lifetimeSecs, user, time.Now())
	cache.creds = TurnCredentials{
		Username:    user,
		Password:    pass,
		ServerAddrs: addrs,
		ExpiresAt:   expiry,
		ValidUntil:  valid,
		FetchedAt:   time.Now(),
		Link:        link,
		Origin:      credOriginOf(user),
	}
	// Written with the slot's lock held: once per trip to VK, with the group's
	// other workers waiting on that trip anyway (turn_creds_store.go).
	noteSlotCreds(cacheID, cache.creds)
	saveTurnCreds(time.Now())
	// A lifetime, not a wall-clock time: Go on Android formats in UTC, while
	// logcat stamps the line in local time, so "until 04:55" on a line stamped
	// 06:56 read as creds that had expired two hours ago.
	goodFor := ""
	if !valid.IsZero() {
		goodFor = fmt.Sprintf(", good for %v", time.Until(valid).Round(time.Second))
	}
	turnLog("[STREAM %d] Credentials %s cached for %v (cache=%d, api_ttl=%ds%s)",
		streamID, credsTag(user), time.Until(cache.creds.ExpiresAt).Round(time.Second), cacheID, lifetimeSecs, goodFor)
	return user, pass, addrs, nil
}

// credsRefreshAhead is how long before the end a source states a credential's
// successor is fetched: our server's contract (2026-12-03) asks for 20–30
// minutes before expires_at. The credential still serves the streams that
// dialled with it until that end, and new ones while no successor can be had
// (keepCredsOnFailure). var: tests shrink it.
var credsRefreshAhead = 25 * time.Minute

// credsDeadlines says when a credential just fetched is due for its successor
// (the slot's ExpiresAt) and the end its source states (ValidUntil, zero when
// it states none). A lifetime from the source — our server's expires_at less
// the clock (parseServerCreds) — makes both: due credsRefreshAhead before the
// end, or half way for one that lives less than twice that, never further than
// defaultCycleSecs. VK states none (api_ttl=0s in every log line): the stamp in
// the username decides, else credentialLifetime.
func credsDeadlines(lifetimeSecs int, user string, now time.Time) (due, valid time.Time) {
	if lifetimeSecs > int(cacheSafetyMargin.Seconds()) {
		life := time.Duration(lifetimeSecs) * time.Second
		valid = now.Add(life)
		ahead := credsRefreshAhead
		if life < 2*ahead {
			ahead = life / 2
		}
		due = valid.Add(-ahead)
		if cap := now.Add(time.Duration(defaultCycleSecs) * time.Second); due.After(cap) {
			due = cap
		}
		return due, valid
	}
	if until, ok := credentialExpiryFromUsername(user); ok {
		return credentialCacheExpiry(until, now), time.Time{}
	}
	return now.Add(credentialLifetime - cacheSafetyMargin), time.Time{}
}

// credsKeepBackoff is the wait before each next try for a successor while the
// slot keeps serving a credential whose successor could not be had: doubling
// from the first, then the last over and over.
var credsKeepBackoff = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute}

// keepCredsOnFailure says whether prev, what the slot holds, is served once
// more after the fetch for its successor failed with err, and until when the
// slot holds it before it tries again (its new ExpiresAt); tries is how many
// such failures came before this one.
//
// Only when our server had no credential for us (errServerCredsUnavailable:
// 503, a throttle, no way through to it) and prev is good for more than
// cacheSafetyMargin by the end the server stated. The contract: the old
// credential works until its expires_at, the client retries with a backoff
// meanwhile. A credential the relays refused (expireCredsLocked clears its
// ValidUntil), one from VK (no ValidUntil), a session the server refuses (401),
// a stop: the error stands.
func keepCredsOnFailure(prev TurnCredentials, link string, err error, tries int, now time.Time) (time.Time, bool) {
	if !errors.Is(err, errServerCredsUnavailable) || prev.Username == "" || prev.Link != link {
		return time.Time{}, false
	}
	last := prev.ValidUntil.Add(-cacheSafetyMargin)
	if !now.Before(last) {
		return time.Time{}, false
	}
	next := now.Add(credsKeepBackoff[min(tries, len(credsKeepBackoff)-1)])
	if next.After(last) {
		next = last
	}
	return next, true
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
