/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pion/stun/v3"
)

const (
	defaultCycleSecs = 36000 // cap for the credential cache TTL (see credentials.go)
	workerStagger    = 500 * time.Millisecond
)

// vkSemaphore limits concurrent VK API credential fetches across all groups.
// A limit of 2 lets pairs of groups fetch in parallel while avoiding
// hammering VK with unbounded concurrent authentication requests. Taken by
// getCredsCached on a miss only, never around a lookup (see there).
var vkSemaphore = make(chan struct{}, 2)

// allocSlots bounds concurrent TURN Allocate() handshakes per relay. Without it,
// streams spaced by stagger still pile up because Allocate retransmits for
// ~7.8s (RTO=200ms, 7 attempts) — the first alloc hasn't failed before the 6th
// stream starts, so the server's per-IP path sees a burst and silently drops a
// share of them. Cap 3 keeps the first stream unblocked while smoothing the
// fan-out behind it.
//
// Per relay, not global: the burst being paced is one relay's, and a relay that
// has gone silent holds its slots for the whole 7.8s. With one shared pool three
// Allocates hanging on a dark relay blocked every dial to the relay that was
// answering (see relayHeadStart).
const allocSlotsPerRelay = 3

var allocSlots = struct {
	sync.Mutex
	byRelay map[string]chan struct{}
}{byRelay: map[string]chan struct{}{}}

func allocSlotsFor(addr string) chan struct{} {
	allocSlots.Lock()
	defer allocSlots.Unlock()
	sem := allocSlots.byRelay[addr]
	if sem == nil {
		sem = make(chan struct{}, allocSlotsPerRelay)
		allocSlots.byRelay[addr] = sem
	}
	return sem
}

// allocSlot is one held Allocate slot. It is released by whichever comes
// first — the Allocate returning, or the head start on its relay running out
// (see runWithCreds) — and only once.
type allocSlot struct {
	sem  chan struct{}
	once sync.Once
}

// acquireAllocSlot waits for a free Allocate slot on addr; nil if ctx ends first.
func acquireAllocSlot(ctx context.Context, addr string) *allocSlot {
	sem := allocSlotsFor(addr)
	select {
	case sem <- struct{}{}:
		return &allocSlot{sem: sem}
	case <-ctx.Done():
		return nil
	}
}

func (s *allocSlot) release() {
	if s != nil {
		s.once.Do(func() { <-s.sem })
	}
}

// WorkerGroupConfig — parameters for one stream group (one VK link).
type WorkerGroupConfig struct {
	GroupID  int
	Link     string
	PeerAddr *net.UDPAddr
	UseUDP   bool
	PeerType string
	TurnIP   string
	TurnPort int
	// ExtraRelays join the relays VK hands out for the link (relay_extra.go).
	ExtraRelays []string

	// Set for the length of one attempt (pinTransport): the transport it was
	// registered with, so that its server order and every dial of its race read
	// the same one, whatever the setting does meanwhile.
	transportPinned bool
	pinnedTCP       bool
}

// pinTransport returns cfg for one attempt, tied to the transport it was
// registered with (see beginAttempt).
func (cfg WorkerGroupConfig) pinTransport(overTCP bool) WorkerGroupConfig {
	cfg.transportPinned, cfg.pinnedTCP = true, overTCP
	return cfg
}

// WorkerGroup runs the streams for one VK link using an error-driven, per-worker
// model — no group-level rotation timer, no batch kill/restart.
//
// Credentials are fetched lazily through the shared cache (fetchCreds →
// getCredsCached, single-flight per slot) and kept warm by the cache's own TTL.
// pion/turn refreshes each live TURN allocation internally (Refresh at
// lifetime/2, see internal/client/allocation.go), so a healthy stream never
// needs new credentials — our STUN keepalive is only a NAT keepalive. A worker
// re-fetches (throttled, via refreshGroupCreds) ONLY when its own session fails
// with an auth/quota error, then reconnects itself; healthy sibling streams are
// never torn down.
//
// WorkerGroup blocks until every worker has exited (ctx cancellation) so the
// caller's done-channel / graceful TURN release (deferred relayConn.Close →
// Refresh(lifetime=0) in runWithCreds) semantics are preserved.
func WorkerGroup(ctx context.Context, cfg WorkerGroupConfig, streams []*stream) {
	var wg sync.WaitGroup

	delays := workerStartDelays(len(streams), startLanes(cfg), func() time.Duration {
		return time.Duration(rand.Intn(200)) * time.Millisecond
	})
	for i, s := range streams {
		stagger := delays[i]

		wg.Add(1)
		go func(s *stream, stagger time.Duration) {
			defer wg.Done()
			runWorker(ctx, cfg, s, stagger)
		}(s, stagger)
	}
	wg.Wait()
}

// startLanes is how many streams may start at once: one per relay the streams
// spread over from the first dial, which with extras in the config is the
// extras (relay_extra.go: they carry, the link's own are the reserve; a TurnIP
// pin leaves one relay). Without extras the link's own are not known until the
// credentials come, so the streams start in one lane as before.
func startLanes(cfg WorkerGroupConfig) int {
	if cfg.TurnIP != "" {
		return 1
	}
	seen := map[string]bool{}
	for _, r := range cfg.ExtraRelays {
		seen[r] = true
	}
	if len(seen) < 2 {
		return 1
	}
	return len(seen)
}

// workerStartDelays is each stream's start delay. The streams of one lane are
// spaced at least workerStagger (500ms) apart — the jitter is added on top,
// never subtracted, so the gap never dips below the floor — and the first of
// every lane starts at once, stream 0 among them, to keep tunnel-up fast.
//
// WHY lanes. The stagger keeps one relay from seeing a burst: Allocates pile
// up behind their retransmits over UDP (allocSlots) and over TCP a burst of
// SYNs to one host is what the mobile network punishes (relay_connect_pacing.go).
// Both are per relay, and the streams spread over the relays by stream ID
// (assignRelaysAround rotates the tier by streamID % len), so stream i and
// stream i+lanes head for the same relay and streams i…i+lanes-1 for different
// ones. One queue for all of them cost the start the whole spread: on the bench
// of 2026-11-07 (Pixel, RTK LTE over TCP and the iPhone hotspot over UDP) ten
// streams over three extras came up one every 0.6 s, the tenth at 6 s, 20
// streams at 6.5-10 s — the tunnel ran its first seconds on a few streams at
// ~1.6 Mbit/s each (the per-allocation cap). With a lane per relay the same
// ten are up in ~2 s. A rest mark that empties a lane's relay sends its
// streams to a neighbour's, where the per-relay pacing and slots space them
// again: the lanes are a plan for the start, the pacing is the guard.
func workerStartDelays(n, lanes int, jitter func() time.Duration) []time.Duration {
	if lanes < 1 {
		lanes = 1
	}
	cum := make([]time.Duration, lanes)
	out := make([]time.Duration, n)
	for i := range out {
		lane := i % lanes
		out[i] = cum[lane]
		cum[lane] += workerStagger + jitter()
	}
	return out
}

// runWorker drives a single persistent stream: fetch creds → connect → on exit,
// re-fetch creds (only for auth/quota errors) and reconnect. It returns when ctx
// is cancelled, or when a credential failure is one that retrying cannot fix —
// a dead call, or a captcha that lost the solve ladder maxCaptchaFailStreak
// times in a row. Giving up is reported through reportWorkerGaveUp, which
// escalates to a user-visible terminal failure once no worker is left.
//
// Streams spread their preferred relays by stream ID, over UDP and TCP alike (see
// assignRelays). Remaining candidates are tried if the preferred relay fails or
// exceeds its head start.
// failStreak only
// counts consecutive connect failures to drive the retry backoff. A session
// that stayed up for a while (or was closed cleanly by the server) resets the
// streak for a fast retry.
func runWorker(ctx context.Context, cfg WorkerGroupConfig, s *stream, stagger time.Duration) {
	if stagger > 0 {
		select {
		case <-time.After(stagger):
		case <-ctx.Done():
			return
		}
	}

	var st workerBackoff
	defer leaveTheDark(s)  // dark_scout.go
	defer leavePeerLine(s) // peer_silence.go
	credFailStreak := 0    // consecutive credential fetches that failed for any reason
	for {
		// Parked while there is no physical network at all (network_availability.go).
		if !waitForNetwork(ctx) {
			return
		}

		// Fetch credentials via the shared cache. A cache hit is cheap (no VK
		// call); on a miss the per-slot lock single-flights the fetch so the
		// group's workers don't stampede VK, and the fetch takes vkSemaphore
		// itself (getCredsCached). A failed fetch is single-flighted too: until
		// the slot's next trip is due, the group's workers get its error back
		// (credFailure).
		user, pass, addrs, err := fetchCreds(ctx, cfg.Link, cfg.GroupID)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !isNetworkAvailable() {
				// Offline: not evidence about the credential, and the gate above
				// already parks the retry. Don't let it age the streaks.
				continue
			}

			// A dead call or one that needs a logged-in account cannot be fixed by
			// any number of retries — the startup path already treats both as
			// terminal (see the -2/-4 returns in wgTurnProxyStart). Mid-session they
			// used to fall into the same endless 30s loop as a lost packet.
			if isTerminalCredError(err) {
				reportWorkerGaveUp(s.id, err.Error())
				return
			}

			credFailStreak++
			streak := credFailStreak
			var wait time.Duration
			var failed *slotFetchError
			switch {
			case errors.Is(err, errCaptchaUnsolved), errors.Is(err, errCaptchaLockout):
				// Either this worker just lost the solve ladder, or another one did
				// and the global lockout is still armed. Both mean the same thing:
				// the captcha gate is not opening. Give up once the session has spent
				// its budget of ladders — including the dialogs they put in front of
				// the user — rather than reopening it for as long as the tunnel is up.
				if captchaFailureStreak() >= maxCaptchaFailStreak {
					reportWorkerGaveUp(s.id, "captcha unsolved")
					return
				}
				// The lockout window (exponential, see bumpCaptchaLockout) is the real
				// pacing here: nothing can succeed before it expires, so sleep it out
				// instead of retrying on a cadence it would only reject again.
				wait = captchaLockoutRemaining() + time.Duration(rand.Intn(5000))*time.Millisecond
				if wait < 5*time.Second {
					wait = 5 * time.Second
				}
			case errors.As(err, &failed):
				// Everything else (VK rate limit, HTTP failure, a transient 5xx, an
				// error nobody has classified yet) is assumed recoverable, so the
				// worker keeps retrying — on the backoff its slot keeps for the
				// whole group, not on one of its own. With a streak per worker,
				// every worker of the group went to VK for itself: the slot's lock
				// single-flighted the fetch, but not its failure, so each worker
				// that had waited on it made its own trip as soon as it got the
				// lock. Pixel signed in to a VK account, 2026-12-03, ten streams in
				// one group and an unclassified OK join error: 34 joins as the
				// account in 30 s. Now the slot remembers the failure, the group
				// waits for its next trip together, and the worker that gets the
				// lock then makes it for all of them (credFailure).
				streak, wait = failed.streak, time.Until(failed.retryAt)
			default:
				// A failure the slot does not remember: a credential with no usable
				// relay in it (fetchCreds' checks, after a cache hit), or a fetch
				// that failed with no network, which came back in between. The
				// worker's own backoff, as before.
				wait = credRetryDelay(credFailStreak)
			}

			if failed != nil && failed.shared {
				// Not an error of this worker's: the group's fetch has said it
				// already, at error level.
				turnLog("[WORKER %d] Credential error of the group's fetch %v ago (streak %d) — retry in %v",
					s.id, time.Since(failed.failedAt).Round(time.Second), streak, wait.Round(time.Second))
			} else {
				turnErrorLog("[WORKER %d] Credential error (streak %d, captcha %d/%d): %v — retry in %v",
					s.id, streak, captchaFailureStreak(), maxCaptchaFailStreak, err, wait.Round(time.Second))
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return
			}
			continue
		}
		credFailStreak = 0

		// The network can disappear while credentials are being fetched.
		if !isNetworkAvailable() {
			continue
		}

		// Apply optional manual TurnIP/TurnPort override to the fetched list,
		// and the relays the config adds to it — not to our server's
		// credential, which keeps the relays it came with (startExtraRelays).
		addrs = applyTurnOverride(addrs, cfg)
		if !isServerCred(user) {
			addrs = withExtraRelays(addrs, cfg)
		}

		if s.attemptOnce(ctx, cfg, user, pass, addrs, &st) {
			return
		}
	}
}

// workerWait is a wait a worker goes into before its next attempt.
type workerWait struct {
	stream int
	delay  time.Duration // at most, if parked
	// wakeable: a move to another network or transport ends it; revivable: so
	// does another stream's session getting through; parked: it lasts while the
	// path is dark rather than for delay (path_revival.go).
	wakeable, revivable, parked bool
}

// workerWaits is called as a worker goes into the wait before its next attempt.
// A seam for the tests, which have to know the worker is in that wait and not
// still on its way there.
var workerWaits = func(workerWait) {}

// workerBackoff is what one attempt leaves for the next.
type workerBackoff struct {
	failStreak int
	// failedHeads are the heads the attempts of this streak started on. A head
	// change resets the streak only to a relay not among them (attemptOnce);
	// reset forgets them with the streak.
	failedHeads map[string]struct{}
	// The credential that has had its one more try after a 486 beside a relay
	// that never answered (see quotaBesideSilence).
	quotaGraceUsed string
	// scouting: the next attempt is this worker's turn to dial a dark path
	// (dark_scout.go).
	scouting bool
	// peerScouting: the next attempt is this worker's turn to dial while the
	// peer is silent behind the relays (peer_silence.go).
	peerScouting bool
}

// reset ends the streak: the next failure starts a new one, on any relay.
func (st *workerBackoff) reset() {
	st.failStreak = 0
	clear(st.failedHeads)
}

// attemptOnce runs one attempt of the worker's loop — the session, and the wait
// before the next one — and reports whether the worker is to stop.
//
// The attempt stays registered (beginAttempt) until the wait is over, not
// just while the session runs: a move to another network or to another relay
// transport recycles it either way, and a worker sitting out a reconnect delay
// is woken by that the same as one in a session — the delay belonged to a path
// that is no longer the one in use. A delay the dark earned also ends when
// another stream's session gets through (path_revival.go).
func (s *stream) attemptOnce(ctx context.Context, cfg WorkerGroupConfig, user, pass string, addrs []string, st *workerBackoff) (stop bool) {
	// Both transports spread the streams over the relays (assignRelays). Health,
	// a resting relay and a relay crowded with orphaned allocations override
	// that preference. Keep
	// the full list for the later retry decision, including relays that recover
	// meanwhile.
	//
	// Registered first: the order below and the dials after it have to follow
	// the transport the attempt is tagged with.
	// The path the attempt begins on, taken before it is registered: a reset
	// after that point — a move, a proxy start, the network lost and back — makes
	// whatever it finds about a path that is gone (dark_scout.go).
	pathAtStart := darkEpoch()
	attempt := beginAttempt(ctx, cfg)
	defer attempt.end()
	s.user.Store(&user)
	defer s.user.Store(nil)
	s.credGroup.Store(int32(cfg.GroupID))
	s.attempt.Store(attempt.a)
	s.relays.Store(&addrs)
	defer s.attempt.Store(nil)
	defer s.relays.Store(nil)
	attemptCfg := cfg.pinTransport(attempt.overTCP)

	// A scout turn is checked again here, after the credential fetch that may
	// have outlasted its lease: one that has passed to another worker since
	// does not dial alongside it, and waits again.
	scouted := st.scouting
	st.scouting = false
	if scouted && !darkScoutDials(s, attempt.overTCP, time.Now()) {
		return s.parkInTheDark(ctx, attempt, st)
	}

	// The same for a peer silent behind relays that answer (peer_silence.go):
	// a scout turn lost meanwhile waits again, and a worker back from its wait
	// while the peer is known to be silent waits in line instead of taking
	// another allocation.
	peerAtStart := peerSilenceEpoch()
	peerScout := st.peerScouting
	st.peerScouting = false
	if peerScout {
		if !peerScoutDials(s, time.Now()) {
			return s.parkWhilePeerSilent(ctx, attempt, peerAtStart, st)
		}
	} else if !scouted && peerSilenceHolds(peerAtStart) {
		turnLog("[WORKER %d] the server is silent behind the relays — waiting in line instead of allocating", s.id)
		return s.parkWhilePeerSilent(ctx, attempt, peerAtStart, st)
	}

	// Just moved off a rested relay: the head the move picked first, the relays
	// losing in that window last (relay_move.go).
	now := time.Now()
	ordered := s.attemptOrder(user, addrs, attemptCfg, now, s.takeMove(now))
	attemptHead := ordered[0]

	// The session and its race get a context of their own, ended with them: a
	// racer still hanging in an Allocate counts against its relay only while
	// this is alive (dialOpts.session), and the attempt now outlives the session
	// by the length of the wait below.
	start := time.Now()
	runCtx, endRun := context.WithCancel(attempt.ctx)
	proven := nextPathProof(attempt.overTCP)
	ownProofs := s.pathProofs.Load()
	heardAtStart := relayHeardMark(attempt.overTCP) // dark_scout.go
	s.peerSilentBehind.Store(nil)
	runErr := s.runWithCreds(runCtx, user, pass, ordered, attemptCfg)
	endRun()
	sessionDur := time.Since(start)
	if behind := s.peerSilentBehind.Swap(nil); behind != nil {
		notePeerSilentBehind(*behind, peerAtStart, time.Now())
	}
	if peerScout {
		peerScoutDone(s, start, time.Now())
	}
	if scouted {
		darkScoutDone(s, attempt.overTCP, start, time.Now(),
			ctx.Err() == nil && !attempt.moved() && s.pathProofs.Load() == ownProofs &&
				parksInTheDark(runErr) && !localNetworkError(runErr))
	}
	if s.pathProofs.Load() != ownProofs {
		// The session got through: only a proof made after it came down says
		// the path is back since (path_revival.go).
		proven = nextPathProof(attempt.overTCP)
	}

	if ctx.Err() != nil {
		return true
	}
	if attempt.moved() {
		// Recycled by a move to another network or relay transport (see
		// network_switch.go), or off a relay that is being rested
		// (relay_rest.go): not a failure of anything, so reconnect at once.
		st.reset()
		return false
	}
	if !isNetworkAvailable() {
		// Skip per-worker retry delays while offline; the gate above resumes
		// the moment a physical network is back.
		return false
	}

	if runErr == nil {
		// runWithCreds returned nil while the tunnel is still up: the TURN
		// server closed this stream. Reconnect just this worker (racing the
		// servers afresh) after a brief delay, with the backoff reset (avoids
		// a hot loop if the server keeps closing immediately).
		turnLog("[WORKER %d] Stream closed by server → reconnecting", s.id)
		st.reset()
		select {
		case <-time.After(time.Duration(500+rand.Intn(500)) * time.Millisecond):
		case <-ctx.Done():
			return true
		}
		return false
	}

	// A 486 right after our own release on one of these relays is VK not
	// having processed that release yet, not a full credential: try the same
	// one again shortly, without rotating it or cooling down, and without
	// counting a failure (see releaseSettleWindow).
	if relay, age, ok := settlingQuotaError(runErr, user, ordered, time.Now()); ok {
		wait := releaseSettleRetry()
		turnLog("[WORKER %d] 486 with our release on %s only %v old — VK has not freed it yet, same creds again in %v",
			s.id, relay, age.Round(100*time.Millisecond), wait.Round(100*time.Millisecond))
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return true
		}
		return false
	}

	// Auth/quota error → throttled, single-flight credential re-fetch so the
	// next iteration picks up a fresh credential. Healthy siblings untouched.
	// Every other error is transient from this worker's point of view: it
	// reconnects (with backoff) rather than giving up, so a stream always
	// recovers on its own — WireGuard and the sibling streams keep running
	// while just this stream is recreated.
	//
	// One exception, once per credential: a 486 from one relay while another's
	// Allocate ended without a TURN answer is tried again as it is before VK
	// is asked for anything (quotaGraceApplies).
	graced := false
	if quota, silent, ok := quotaGraceApplies(runErr, user, st.quotaGraceUsed, credsReplaced(cfg.GroupID, user)); ok {
		st.quotaGraceUsed = user
		graced = true
		turnLog("[WORKER %d] 486 from %s while %s gave no answer — one more try on the same creds before they are given up",
			s.id, quota, silent)
	}
	// Unless it is a 486 the breaker holds minting against: a relay refusing
	// fresh credentials is not cured by another one (quota_breaker.go). Nor a
	// 486 on our server's credential from relays that hold our own allocations
	// on it: that quota frees itself, and the server gives a device few
	// credentials a day (server_creds_quota.go). Either way the credential
	// stays current, and the worker sits out the quota cooldown below.
	if !graced && classifyCredError(runErr) && !quotaRefusalPausesMinting(runErr, cfg.GroupID, user, time.Now()) {
		if why, keep := keepServerCredsOnQuota(runErr, user, ordered, time.Now()); keep {
			noteServerCredsKept(s.id, user, why, time.Now())
		} else {
			refreshGroupCreds(cfg.GroupID, user)
		}
	}

	// A session that stayed up for a while was healthy; treat its drop as a
	// fresh failure (reset the backoff) rather than as part of a failure
	// streak.
	if sessionDur > 60*time.Second {
		st.reset()
	} else {
		st.failStreak++
		if st.failedHeads == nil {
			st.failedHeads = map[string]struct{}{}
		}
		st.failedHeads[attemptHead] = struct{}{}
	}

	// A failure on a server the next attempt will not even dial is not a
	// repeat of the same failure: the election (or a stand-down) has just
	// moved this stream to a different host, and that host deserves a first
	// attempt, not the backoff the dead one earned. Without this a stream
	// that failed twice on a dead relay waited 7-17s before trying the
	// working one — most of TunnelManager's 25s connect budget, spent
	// sleeping next to a server that was already known to work.
	//
	// The next attempt's head by the rule the next attempt dials by, the relay
	// this stream avoids included — as it stands now, after this attempt's own
	// failure may have changed it. Without it, a stream avoiding the head the
	// spread gives it (relay_heard_by_others.go) had a "new" head after every
	// failure and redialed in under a second however often it failed, for as
	// long as the avoidance lasted. A move's head is not reapplied: it is for
	// the one attempt after the move, and that was this one.
	//
	// And only to a relay this streak has not started on (failedHeads): it has
	// had its first attempt, and the streak is its as much as the other's. A
	// stream failing its handshakes under the alibi on both of its relays had a
	// new head after every failure otherwise — the avoidance of one relay ends
	// with the first failure on the other (flowFailRun counts one relay), the
	// spread's head is back, and after two failures there it is avoided again
	// — and so a streak that never grew past its first step. The set lives as
	// long as the streak: reset forgets it, this reset keeps it.
	if next := s.attemptOrder(user, addrs, attemptCfg, time.Now(), nil)[0]; next != attemptHead {
		if _, failed := st.failedHeads[next]; !failed {
			st.failStreak = 0
		}
	}

	retryDelay := reconnectDelay(st.failStreak)
	note := ""
	// Whether a move to another network or relay transport ends the wait below:
	// an ordinary reconnect delay was earned on a path that is then no longer
	// the one in use.
	wakeable := true
	// 486 (TURN allocation quota) after a mass teardown — say a host freeze
	// past the relay idle timeout, or a second network drop within ten
	// minutes, where the server-side allocations survive as ghosts still
	// holding the credential's quota — needs a new credential.
	//
	// If this credential has already been replaced — this worker's
	// refreshGroupCreds above force-expired the slot, or a sibling's did, or
	// the new one is already in — the 486 says nothing about the next
	// attempt, which runs on another identity. Retry at once: the first
	// worker back fetches the new credential (the slot lock single-flights
	// it), the rest take it from the cache. The rotation is lazy — nothing
	// fetches until a worker comes back for it — so the long cooldown here
	// only postponed the fetch: on the device on 2026-09-18 the new
	// credential was requested 5.2s after the rotation, the last stream came
	// back 15s after the network did.
	//
	// A 486 on the credential that is still current (the rotation was
	// throttled: it is the one fetched moments ago) gets the long jittered
	// cooldown, so a quota that stays full is not hammered in lockstep.
	if graced {
		// At once, whatever the streak: this is the try the credential is owed.
		retryDelay = reconnectDelay(0)
		note = " (one more try on these creds)"
	} else if isQuotaError(runErr) {
		if credsReplaced(cfg.GroupID, user) {
			st.reset()
			retryDelay = reconnectDelay(st.failStreak)
			note = " (on replaced creds)"
		} else {
			retryDelay = quotaCooldown()
			// Not cut short by a change of transport: the quota is the
			// credential's on the relay, however the relay is reached.
			wakeable = false
		}
	}
	// A handshake failed behind relays that answer while the peer is silent
	// behind them: no redial at all until it answers, but the scout's
	// (peer_silence.go). Each redial would be another allocation that cannot
	// carry anything.
	if wakeable && errors.Is(runErr, errDataPlaneHandshake) {
		if silent, why := findsPeerSilent(cfg.PeerAddr.String(), len(addrs), peerAtStart, start, time.Now()); silent {
			turnErrorLog("[WORKER %d] Error (streak %d): %v → parked: %s", s.id, st.failStreak, runErr, why)
			return s.parkWhilePeerSilent(ctx, attempt, peerAtStart, st)
		}
	}
	// Into a path that is dark still, no redial at all until it is back (but
	// the scout's, dark_scout.go); and out of one, a delay the dark earned does
	// not outlast it (path_revival.go).
	if wakeable && parksInTheDark(runErr) {
		if dark, why := findsTheDark(attempt.overTCP, heardAtStart, pathAtStart, start, runErr, time.Now()); dark {
			turnErrorLog("[WORKER %d] Error (streak %d): %v → parked: the path to the relays is dark (%s)",
				s.id, st.failStreak, runErr, why)
			return s.parkInTheDark(ctx, attempt, st)
		}
	}
	turnErrorLog("[WORKER %d] Error (streak %d): %v → retry in %v%s", s.id, st.failStreak, runErr, retryDelay, note)
	revivable := wakeable && pathWideFailure(runErr)
	var recycled, revived <-chan struct{}
	if wakeable {
		recycled = attempt.ctx.Done()
	}
	if revivable {
		revived = proven
	}
	workerWaits(workerWait{stream: s.id, delay: retryDelay, wakeable: wakeable, revivable: revivable})
	deadline := time.Now().Add(retryDelay)
	select {
	case <-time.After(retryDelay):
	case <-recycled:
		if ctx.Err() != nil {
			return true
		}
		turnLog("[WORKER %d] the network or the relay transport changed — reconnecting now instead of in %v", s.id, retryDelay)
	case <-revived:
		// One at a time behind the other workers the same proof woke. A move
		// meanwhile ends the wait too, and is taken as one below.
		if !awaitRevivalSlot(attempt.ctx, deadline) && ctx.Err() != nil {
			return true
		}
		st.reset()
		if early := time.Until(deadline); early > 0 && !attempt.moved() {
			turnLog("[WORKER %d] another stream's session got through — the path to the relays is back: reconnecting now, %v early",
				s.id, early.Round(100*time.Millisecond))
		}
	case <-ctx.Done():
		return true
	}
	if attempt.moved() {
		st.reset()
	}
	return false
}

// attemptOrder is the order an attempt of this stream on user's credential
// dials addrs in: streamAttemptOrderAround — move is the head of a move off a
// rested relay, nil for none — with the relay this stream's handshakes keep
// failing on while others hear it put last, for this stream only
// (relay_heard_by_others.go). The attempt's own order and the check of whether
// the next one starts elsewhere (attemptOnce) are both this.
func (s *stream) attemptOrder(user string, addrs []string, cfg WorkerGroupConfig, now time.Time, move *relayMove) []string {
	ordered := streamAttemptOrderAround(user, addrs, s.id, cfg, now, move)
	if avoid := s.avoidedRelay(); avoid != "" {
		ordered = relayLast(ordered, avoid)
	}
	return ordered
}

const (
	// maxCaptchaFailStreak is how many captcha solve ladders — each of which can
	// end in a full-screen dialog — the session runs back to back before the
	// workers accept that the gate is not opening and stop. Counted session-wide
	// (see captchaFailureStreak); each failure also widens the global lockout, so
	// the five attempts stretch over ~15 minutes instead of hammering the user.
	maxCaptchaFailStreak = 5
)

// credRetryBase is the first backoff after a failed credential fetch,
// credRetryMax caps the exponential growth, and up to credRetryJitter is added
// on top. Variables only so the tests can shrink them.
var (
	credRetryBase   = 30 * time.Second
	credRetryMax    = 5 * time.Minute
	credRetryJitter = 5 * time.Second
)

// credRetryDelay returns the jittered backoff before retrying a credential fetch
// that failed for a recoverable reason: 30s, 1m, 2m, 4m, then 5m. A flat 30s
// forever kept a permanently broken group hitting VK 120 times an hour. It is
// the slot's backoff, shared by the group's workers (credFailure), not each
// worker's own.
func credRetryDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := credRetryBase << uint(min(streak-1, 4))
	if d > credRetryMax {
		d = credRetryMax
	}
	if credRetryJitter > 0 {
		d += time.Duration(rand.Int63n(int64(credRetryJitter)))
	}
	return d
}

// isTerminalCredError reports whether a credential failure is one that no retry
// can fix: the VK call has ended or the join link is invalid (CALL_UNAVAILABLE),
// the call refuses anonymous joins (CALL_REQUIRES_AUTH), or our server will not
// serve the app's session — its subscription ran out mid-session
// (SERVER_CREDS_UNAUTHORIZED).
func isTerminalCredError(err error) bool {
	return isCallUnavailable(err) || errors.Is(err, errCallRequiresAuth) || errors.Is(err, errServerCredsUnauthorized)
}

// reconnectDelay returns the backoff before a worker's next connect attempt.
// Transient TURN allocate failures (a lost UDP packet, a brief server-side
// race) usually clear on a fresh attempt — and the next attempt re-races all
// servers anyway — so the first couple of retries are fast (~0.5-1s) before
// falling back to jittered exponential backoff for a genuinely dead path.
func reconnectDelay(failStreak int) time.Duration {
	if failStreak <= 1 {
		return time.Duration(500+rand.Intn(500)) * time.Millisecond
	}
	exp := uint(failStreak - 1)
	if exp > 4 {
		exp = 4
	}
	base := time.Duration(1<<exp) * time.Second // 2,4,8,16,16s
	if base > 30*time.Second {
		base = 30 * time.Second
	}
	return base + time.Duration(5+rand.Intn(11))*time.Second
}

// isQuotaError reports whether err is specifically a TURN allocation-quota
// rejection (486). Narrower than classifyCredError: only the quota case warrants
// the long quotaCooldown, because the cred IS valid — its allocation slots are
// just full (usually with our own zombie allocations after a mass teardown).
// isAllocateMismatch: the relay answered 437 — a 5-tuple that already has an
// allocation (Allocate: the translator handed this socket the port of one out
// of reach), or none any more (Refresh, a deallocate). Never the credential's
// fault, and not the relay's: the worker's next attempt takes a fresh socket.
func isAllocateMismatch(err error) bool {
	code, ok := turnErrorCode(err)
	return ok && code == stun.CodeAllocMismatch
}

func isQuotaError(err error) bool {
	if code, ok := turnErrorCode(err); ok {
		return code == stun.CodeAllocQuotaReached
	}
	if isTransportError(err) {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "quota")
}

// turnErrorCode extracts the numeric STUN/TURN error code when err carries a
// server error response (pion builds a *stun.TurnError in sendAllocateRequest,
// client.go:441). ok=false for every other error — dial/write failures,
// watchdog, context cancellation.
func turnErrorCode(err error) (stun.ErrorCode, bool) {
	var turnErr *stun.TurnError
	if errors.As(err, &turnErr) {
		return turnErr.ErrorCodeAttr.Code, true
	}
	return 0, false
}

// isTransportError reports whether err is a socket/network-level failure (dial
// refused, EHOSTUNREACH, EPIPE, timeout). Such errors say nothing about the
// credential — and critically, their text carries IPs and ephemeral ports, so
// they must never reach the substring fallbacks below. Field case: an Allocate
// from local port 50819 produced "write udp 10.69.196.227:50819->…: broken
// pipe", whose "508" matched the Insufficient-Capacity pattern and force-expired
// a healthy credential mid-outage.
func isTransportError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var syscallErr syscall.Errno
	return errors.As(err, &syscallErr)
}

// quotaCooldown is the jittered backoff after a 486 on a credential that is still
// current — its rotation was throttled, so the next attempt would run on the same
// full quota. 5-13s spreads the N simultaneously-saturated workers so they don't
// retry in lockstep and re-hit 486. (A 486 on a credential already replaced
// retries at once; see runWorker.)
func quotaCooldown() time.Duration {
	return 5*time.Second + time.Duration(rand.Intn(8001))*time.Millisecond
}

// classifyCredError reports whether err from a TURN session indicates the
// credential should be re-fetched: TURN allocation quota (486) or stale/invalid
// credentials (401/stale nonce/etc.). Other errors (dial failures, watchdog,
// transient drops) are handled by a plain reconnect that keeps the credential.
//
// Classification is code-driven where possible: pion surfaces a server error
// response as *stun.TurnError, so the numeric code is authoritative. Bare
// substring matching on the message is the fallback for errors that never carry
// a code (our own wrappers, non-pion paths) — and it runs only after transport
// errors are excluded, because their addresses/ports collide with the numeric
// patterns (see isTransportError). The surviving numeric patterns are anchored
// on "error " for the same reason.
func classifyCredError(err error) bool {
	if code, ok := turnErrorCode(err); ok {
		switch code {
		// 437 is not here. iOS field log 2026-09-28 12:58: Allocate answered
		// 437 on a fresh socket, the credential was rotated, and the fresh
		// credential got the same 437 on both relays — the 5-tuple was the
		// problem (a port the translator reused for an allocation out of
		// reach), and the worker's next socket succeeded. A trip to VK for it
		// is a step towards a captcha for nothing (isAllocateMismatch).
		case stun.CodeUnauthorized, // 401
			stun.CodeStaleNonce,           // 438
			stun.CodeWrongCredentials,     // 441
			stun.CodeAllocQuotaReached,    // 486
			stun.CodeInsufficientCapacity: // 508
			return true
		}
		return false
	}
	if isTransportError(err) {
		return false
	}
	e := strings.ToLower(err.Error())
	return strings.Contains(e, "quota") ||
		strings.Contains(e, "error 486") ||
		strings.Contains(e, "allocation quota reached") ||
		strings.Contains(e, "error 401") ||
		strings.Contains(e, "unauthorized") ||
		strings.Contains(e, "stale nonce") ||
		strings.Contains(e, "attribute not found") ||
		strings.Contains(e, "error 508") ||
		strings.Contains(e, "error 29")
}

// applyTurnOverride applies the optional manual TurnIP/TurnPort pin to the
// fetched TURN server list. A TurnIP pin replaces the whole list with the single
// pinned server; a bare TurnPort rewrites the port on every server. Returns a
// fresh slice when rewriting — addrs may alias the cached ServerAddrs slice
// (returned by reference on a cache hit), so it must not be mutated in place.
func applyTurnOverride(addrs []string, cfg WorkerGroupConfig) []string {
	if cfg.TurnIP != "" {
		_, origPort, _ := net.SplitHostPort(addrs[0])
		port := origPort
		if cfg.TurnPort != 0 {
			port = fmt.Sprintf("%d", cfg.TurnPort)
		}
		return []string{net.JoinHostPort(cfg.TurnIP, port)}
	}
	if cfg.TurnPort != 0 {
		rewritten := make([]string, len(addrs))
		for i, a := range addrs {
			origHost, _, _ := net.SplitHostPort(a)
			rewritten[i] = net.JoinHostPort(origHost, fmt.Sprintf("%d", cfg.TurnPort))
		}
		return rewritten
	}
	return addrs
}
