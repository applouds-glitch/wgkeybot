/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// The server that is silent behind relays that answer, and the one worker at a
// time that dials it.
//
// Field logs of 2026-12-04/05: from 19:24 UTC nothing the VK relays sent reached
// two of our nodes (berlin, berlin2), while the relays went on taking our
// Allocates and granting the node permission in 13-17 ms. Every stream's
// data-plane handshake failed 2 s later — "the relay granted the peer
// permission, but no reply came back through it" — and its relay was taken out
// of rotation for the session (turn_server_demotion.go). That moved the
// stream's next attempt to a relay its streak had not started on, so the streak
// began again at its fast step (attemptOnce) and the worker redialed in
// 0.5-1 s, until it had failed on every relay of its link. Ten workers did that
// at once, each attempt a new allocation: about thirty in the first eight
// seconds of a start, 50-70 a minute in all, and Kotlin started the proxy again
// 0.1 s after each start gave up. Fourteen landed on one relay within 5 s, the
// fifteenth drew a 486, and on our server's credentials each 486 had cost one of
// the few the server gives a device a day (server_creds_quota.go). None of it
// could have got through: the node was cut off for everyone, through every
// relay.
//
// The dark (dark_scout.go) does not see this. It is a path on which no relay is
// heard, and here every relay answers: what is silent is the peer behind them.
// So the peer's silence has a verdict of its own. A handshake that failed
// after its relay granted the peer permission — the relay working, the peer not
// answering through it (relayWriteProbe) — is evidence against the peer, not
// the relay, once a second relay says the same (peerSilentRelaysMin; with a
// single relay, as a pinned TurnIP gives, there is no second to ask, and more
// allocations on that one only fill its quota faster) with no session getting
// through in between and no stream up that hears the peer. Evidence older than
// peerSilentEvidenceWindow does not count.
//
// While the verdict holds, a worker whose attempt fails its handshake, and a
// worker coming back from its wait to dial, is parked instead: no allocation.
// The parked workers wait in line, and the one at its head dials — the scout —
// no sooner than peerScoutPeriod after the last scout attempt began and
// peerScoutGap after it ended. Then it goes to the back of the line: the turns
// pass through every worker and so every link's relays. The period grows with
// the silence — 6 s, 15 s after a minute, 30 s after five — because each turn
// is an allocation, and a node cut off for an hour would otherwise cost VK 600
// of them. A scout's turn is lost if it is not back with its credential within
// darkScoutLease, as in the dark; once it dials, the turn is its own until the
// attempt ends.
//
// The verdict ends with the first session that gets through over any relay
// (notePathProven), a stream that is up hearing the peer, or a reset — a move
// to another network or relay transport, a proxy start (resetDarkPaths) — and
// the parked workers go one at a time, as a proof wakes them (awaitRevivalSlot).
//
// It does not shorten a start that cannot succeed: the start still gives up
// after its 30 s without a proof, as before, but with a code of its own while
// the verdict stands (startPeerSilent), on which the app looks for a new
// config instead of trying another stream count. It cuts what that start costs —
// about ten allocations for the first wave, which is in the air before the
// first handshake can fail, and one per scout turn after it.

var (
	peerSilentRelaysMin      = 2                // distinct relays whose permission was granted and nothing came back
	peerSilentEvidenceWindow = 60 * time.Second // evidence older than this does not count
	peerScoutGap             = 500 * time.Millisecond
	peerScoutPeriodFirst     = 6 * time.Second  // between scout starts in the first minute of a silence
	peerScoutPeriodLater     = 15 * time.Second // up to five minutes in
	peerScoutPeriodLong      = 30 * time.Second // after that
	peerSilentParkMax        = 60 * time.Second // a park re-arms past this while the silence holds
)

// peerScoutPeriod is the time from one scout attempt's start to the next after
// the peer has been silent for silentFor.
func peerScoutPeriod(silentFor time.Duration) time.Duration {
	switch {
	case silentFor >= 5*time.Minute:
		return peerScoutPeriodLong
	case silentFor >= time.Minute:
		return peerScoutPeriodLater
	}
	return peerScoutPeriodFirst
}

type peerSilenceState struct {
	sync.Mutex
	epoch uint64 // every reset starts another
	// behind holds the relays that granted the peer permission and carried
	// nothing back, with when, since the peer last answered.
	behind    map[string]time.Time
	found     bool
	since     time.Time
	scout     *stream
	dialing   bool // the scout has dialed: its turn lasts until its attempt ends
	lastScout *stream
	leaseTill time.Time
	nextScout time.Time
	waiting   []*stream
}

var peerSilence = peerSilenceState{behind: map[string]time.Time{}}

// peerSilenceEpoch is the number of the path the verdict belongs to now; an
// attempt takes it as it begins.
func peerSilenceEpoch() uint64 {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	return peerSilence.epoch
}

// resetPeerSilence forgets the evidence, the verdict and the line, and starts
// another path: another network, another relay transport, another proxy.
// Workers parked on it see it within peerSilentPoll, or are woken by the move
// itself; a parked worker puts itself back in line at every poll, so the line
// a reset empties holds no worker of another proxy at its head.
func resetPeerSilence() {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	peerSilence.epoch++
	peerSilence.clearLocked()
	peerSilence.nextScout = time.Time{}
	peerSilence.lastScout = nil
	peerSilence.waiting = nil
}

func (p *peerSilenceState) clearLocked() {
	clear(p.behind)
	p.found, p.scout, p.dialing = false, nil, false
}

// peerAnswered ends the verdict and the evidence: a session got through, or a
// stream that is up heard the peer.
func peerAnswered(now time.Time) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	if peerSilence.found {
		turnLog("[PEER] the server answered through a relay after %v silent — the parked workers go, one at a time",
			now.Sub(peerSilence.since).Round(100*time.Millisecond))
	}
	peerSilence.clearLocked()
}

// notePeerSilentBehind records that relay granted the peer permission and
// carried nothing back, in an attempt begun on path epoch.
func notePeerSilentBehind(relay string, epoch uint64, now time.Time) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	if epoch != peerSilence.epoch {
		return
	}
	peerSilence.behind[relay] = now
}

// peerHeard reports whether a stream that is up, over either relay transport,
// has heard the peer within quiet.
func peerHeard(now time.Time, quiet time.Duration) bool {
	set := activeStreamSet()
	return heardWithin(false, set, now, quiet) || heardWithin(true, set, now, quiet)
}

// findsPeerSilent reports, for a worker whose attempt begun at attemptStart on
// path epoch has just failed its data-plane handshake, whether the peer is
// silent behind the relays, and records it so; why says how it was told. peer
// names the server for the log; relays is how many the attempt had to dial.
func findsPeerSilent(peer string, relays int, epoch uint64, attemptStart, now time.Time) (silent bool, why string) {
	if peerHeard(now, darkUpQuietAt(now)) {
		peerAnswered(now)
		return false, ""
	}
	peerSilence.Lock()
	defer peerSilence.Unlock()
	p := &peerSilence
	if epoch != p.epoch {
		return false, ""
	}
	if p.found {
		return true, fmt.Sprintf("the server has not answered through any relay for %v", now.Sub(p.since).Round(time.Second))
	}
	for relay, at := range p.behind {
		if now.Sub(at) >= peerSilentEvidenceWindow {
			delete(p.behind, relay)
		}
	}
	if len(p.behind) == 0 || len(p.behind) < min(peerSilentRelaysMin, relays) {
		return false, ""
	}
	behind := make([]string, 0, len(p.behind))
	for relay := range p.behind {
		behind = append(behind, relay)
	}
	sort.Strings(behind)
	p.found, p.since = true, now
	if next := peerScoutNext(attemptStart, now, 0); next.After(p.nextScout) {
		p.nextScout = next
	}
	turnLog("[PEER] %s does not answer through %d relay(s) that granted it permission (%s) — the workers stop allocating, and take turns dialing it alone",
		peer, len(behind), strings.Join(behind, ", "))
	return true, fmt.Sprintf("%d relay(s) granted the server permission and carried nothing back", len(behind))
}

// peerScoutNext is when the next scout attempt may begin after one that began
// at start and ended at end, the peer silent for silentFor.
func peerScoutNext(start, end time.Time, silentFor time.Duration) time.Time {
	next := end.Add(peerScoutGap)
	if p := start.Add(peerScoutPeriod(silentFor)); p.After(next) {
		next = p
	}
	return next
}

// peerSilentNow reports whether the verdict holds on the path in use now: for
// the start that gives up (startTimeoutCode).
func peerSilentNow() bool {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	return peerSilence.found
}

// peerSilenceHolds reports whether the verdict holds on path epoch.
func peerSilenceHolds(epoch uint64) bool {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	return peerSilence.found && peerSilence.epoch == epoch
}

func (p *peerSilenceState) liveScoutLocked(now time.Time) bool {
	return p.scout != nil && (p.dialing || now.Before(p.leaseTill))
}

// waitForPeer puts s at the back of the line.
func waitForPeer(s *stream) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	if !slices.Contains(peerSilence.waiting, s) {
		peerSilence.waiting = append(peerSilence.waiting, s)
	}
}

// stopWaitingForPeer takes s out of the line.
func stopWaitingForPeer(s *stream) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	peerSilence.waiting = slices.DeleteFunc(peerSilence.waiting, func(w *stream) bool { return w == s })
}

// leavePeerLine takes s out of the line and gives up its scout turn if it
// holds one: a worker that stops.
func leavePeerLine(s *stream) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	peerSilence.waiting = slices.DeleteFunc(peerSilence.waiting, func(w *stream) bool { return w == s })
	if peerSilence.scout == s {
		peerSilence.scout, peerSilence.dialing = nil, false
	}
}

// takePeerScout gives s the next scout turn if the verdict holds on path epoch,
// s is at the head of the line, the turn is due and no scout holds a live one;
// changed reports a scout other than the last.
func takePeerScout(s *stream, epoch uint64, now time.Time) (taken, changed bool) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	p := &peerSilence
	if !p.found || p.epoch != epoch || now.Before(p.nextScout) || len(p.waiting) == 0 || p.waiting[0] != s {
		return false, false
	}
	if p.liveScoutLocked(now) {
		return false, false
	}
	p.waiting = p.waiting[1:]
	changed = p.lastScout != s
	p.scout, p.dialing, p.lastScout, p.leaseTill = s, false, s, now.Add(darkScoutLease)
	return true, changed
}

// peerScoutDials reports whether s, back from a scout turn with its credential,
// is to dial: it still holds the turn, which is then its own until its attempt
// ends (peerScoutDone) — or the verdict no longer holds.
func peerScoutDials(s *stream, now time.Time) bool {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	p := &peerSilence
	if p.scout == s && (p.dialing || now.Before(p.leaseTill)) {
		p.dialing = true
		return true
	}
	return !p.found
}

// peerScoutDone ends s's scout turn, if it dialed in it and still holds it, for
// an attempt that began at start: the next is due by peerScoutNext.
func peerScoutDone(s *stream, start, now time.Time) {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	p := &peerSilence
	if p.scout != s || !p.dialing {
		return
	}
	p.scout, p.dialing = nil, false
	if next := peerScoutNext(start, now, now.Sub(p.since)); next.After(p.nextScout) {
		p.nextScout = next
	}
}

// peerScouted reports whether a worker other than s holds a live scout turn.
func peerScouted(s *stream, now time.Time) bool {
	peerSilence.Lock()
	defer peerSilence.Unlock()
	return peerSilence.scout != s && peerSilence.liveScoutLocked(now)
}

// peerSilentPoll is how often a parked worker looks at the verdict.
var peerSilentPoll = 250 * time.Millisecond

// parkWhilePeerSilent holds a worker while the peer is silent behind the relays
// (see above), and reports whether the worker is to stop. epoch is the path
// the verdict was found on.
func (s *stream) parkWhilePeerSilent(ctx context.Context, attempt *attemptHandle, epoch uint64, st *workerBackoff) (stop bool) {
	// The next proof over either transport: the peer is the same behind both.
	provenUDP, provenTCP := nextPathProof(false), nextPathProof(true)
	workerWaits(workerWait{stream: s.id, delay: peerSilentParkMax, wakeable: true, revivable: true, parked: true})
	waitForPeer(s)
	defer stopWaitingForPeer(s)
	start := time.Now()
	limit := time.NewTimer(peerSilentParkMax)
	defer limit.Stop()
	poll := time.NewTicker(peerSilentPoll)
	defer poll.Stop()

	why := ""
	for why == "" {
		select {
		case <-ctx.Done():
			return true
		case <-attempt.ctx.Done():
			if ctx.Err() != nil {
				return true
			}
			why = "the network or the relay transport changed"
		case <-provenUDP:
			why = "another stream's session got through"
		case <-provenTCP:
			why = "another stream's session got through"
		case <-poll.C:
			now := time.Now()
			if peerHeard(now, pathDarkQuiet) {
				peerAnswered(now)
				why = "a stream heard the server"
				break
			}
			if !peerSilenceHolds(epoch) {
				why = "the server is no longer known to be silent"
				break
			}
			// Back in line every time: a reset empties it without waking anybody.
			waitForPeer(s)
			if taken, changed := takePeerScout(s, epoch, now); taken {
				if changed {
					turnLog("[WORKER %d] its turn to dial the silent server: one allocation while the others wait", s.id)
				}
				st.reset()
				st.peerScouting = true
				return false
			}
		case <-limit.C:
			if peerSilenceHolds(epoch) || peerScouted(s, time.Now()) {
				// The scouts dial it: nobody else needs to.
				limit.Reset(peerSilentParkMax)
				break
			}
			why = "parked for as long as a park may last"
		}
	}
	stopWaitingForPeer(s)
	if !awaitRevivalSlot(attempt.ctx, time.Now().Add(peerSilentParkMax)) && ctx.Err() != nil {
		return true
	}
	st.reset()
	turnLog("[WORKER %d] %s — reconnecting after %v parked", s.id, why, time.Since(start).Round(100*time.Millisecond))
	return false
}
