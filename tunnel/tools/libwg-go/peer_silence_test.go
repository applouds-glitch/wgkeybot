/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"testing"
	"time"
)

const silentPeer = "192.0.2.10:56000"

func freshPeerSilence(t *testing.T) {
	t.Helper()
	resetPeerSilence()
	t.Cleanup(resetPeerSilence)
	t.Cleanup(func() { activeStreams.Store(nil) })
}

// pinPeerScout sets the scout period of a silence's first minute for a test.
func pinPeerScout(t *testing.T, period time.Duration) {
	t.Helper()
	prev := peerScoutPeriodFirst
	peerScoutPeriodFirst = period
	t.Cleanup(func() { peerScoutPeriodFirst = prev })
}

// What finds the peer silent: relays that granted it permission and carried
// nothing back — two of them, or every one the attempt had — with no stream up
// that hears it, and none of it older than the evidence window.
func TestWhatFindsThePeerSilent(t *testing.T) {
	freshPeerSilence(t)
	now := time.Now()
	both := []string{orphanRelay1, orphanRelay2}
	for _, tc := range []struct {
		name    string
		behind  []string
		relays  int // the attempt had to dial
		streams []*stream
		age     time.Duration // of the evidence
		silent  bool
	}{
		{"one relay of two", []string{orphanRelay1}, 2, nil, 0, false},
		{"one relay twice", []string{orphanRelay1, orphanRelay1}, 2, nil, 0, false},
		{"two relays", both, 2, nil, 0, true},
		{"two relays of four", both, 4, nil, 0, true},
		{"the only relay there is", []string{orphanRelay1}, 1, nil, 0, true},
		{"nothing against the only relay", nil, 1, nil, 0, false},
		{"two relays, a stream up hearing the server", both, 2, []*stream{lookout(false, false, now.Add(-time.Second))}, 0, false},
		{"two relays, a stream up over TCP hearing it", both, 2, []*stream{lookout(true, false, now.Add(-time.Second))}, 0, false},
		{"two relays, a stream up that has not heard it for a minute", both, 2, []*stream{lookout(false, false, now.Add(-time.Minute))}, 0, true},
		{"two relays a window ago", both, 2, nil, peerSilentEvidenceWindow, false},
	} {
		resetPeerSilence()
		set := tc.streams
		activeStreams.Store(&set)
		epoch := peerSilenceEpoch()
		for _, r := range tc.behind {
			notePeerSilentBehind(r, epoch, now.Add(-tc.age))
		}
		if silent, why := findsPeerSilent(silentPeer, tc.relays, epoch, now.Add(-2*time.Second), now); silent != tc.silent {
			t.Errorf("%s: silent=%v (%q), want %v", tc.name, silent, why, tc.silent)
		}
	}
}

// The verdict belongs to the path it was found on: an attempt begun before a
// reset (a move, a proxy start) neither adds to the new path's evidence nor
// finds the verdict on it. And it ends with an answer, its evidence with it.
func TestThePeerVerdictBelongsToItsPathAndEndsWithAnAnswer(t *testing.T) {
	freshPeerSilence(t)
	now := time.Now()
	old := peerSilenceEpoch()
	notePeerSilentBehind(orphanRelay1, old, now)
	resetPeerSilence()
	cur := peerSilenceEpoch()
	notePeerSilentBehind(orphanRelay2, old, now)
	notePeerSilentBehind(orphanRelay1, cur, now)
	if silent, _ := findsPeerSilent(silentPeer, 2, cur, now, now); silent {
		t.Fatal("evidence from before the reset counted on the path after it")
	}
	notePeerSilentBehind(orphanRelay2, cur, now)
	if silent, _ := findsPeerSilent(silentPeer, 2, old, now, now); silent {
		t.Fatal("an attempt begun before the reset found the verdict on the path after it")
	}
	if silent, _ := findsPeerSilent(silentPeer, 2, cur, now, now); !silent {
		t.Fatal("two relays granted the permission and carried nothing back, and the peer was not found silent")
	}
	if !peerSilenceHolds(cur) || peerSilenceHolds(old) {
		t.Fatal("the verdict did not hold on its own path alone")
	}
	if !peerSilentNow() {
		t.Fatal("a start giving up now would not say the server is silent (startPeerSilent)")
	}

	peerAnswered(now)
	if peerSilenceHolds(cur) || peerSilentNow() {
		t.Fatal("the verdict outlived the peer's answer")
	}
	notePeerSilentBehind(orphanRelay1, cur, now)
	if silent, _ := findsPeerSilent(silentPeer, 2, cur, now, now); silent {
		t.Fatal("evidence from before the answer still counted")
	}

	// A move to another network or transport starts another path: the start
	// that gives up after it has no verdict to report.
	notePeerSilentBehind(orphanRelay2, cur, now)
	if silent, _ := findsPeerSilent(silentPeer, 2, cur, now, now); !silent {
		t.Fatal("the verdict was not found again")
	}
	resetPeerSilence()
	if peerSilentNow() {
		t.Fatal("the verdict outlived a reset")
	}
}

// The turns: one worker at a time, the head of the line, no sooner than the
// period after the last scout attempt began; a turn not dialed within the lease
// is lost; and the period grows with the silence.
func TestPeerScoutTurns(t *testing.T) {
	freshPeerSilence(t)
	pinPeerScout(t, 6*time.Second)
	t0 := time.Now()
	epoch := peerSilenceEpoch()
	notePeerSilentBehind(orphanRelay1, epoch, t0)
	notePeerSilentBehind(orphanRelay2, epoch, t0)
	if silent, _ := findsPeerSilent(silentPeer, 2, epoch, t0, t0); !silent {
		t.Fatal("not found silent")
	}
	a, b, c := &stream{id: 1}, &stream{id: 2}, &stream{id: 3}
	for _, s := range []*stream{a, b, c} {
		waitForPeer(s)
	}

	at := t0.Add(6 * time.Second)
	if taken, _ := takePeerScout(a, epoch, at.Add(-time.Second)); taken {
		t.Fatal("a turn before the period since the finding attempt began")
	}
	if taken, _ := takePeerScout(b, epoch, at); taken {
		t.Fatal("a turn for a worker not at the head of the line")
	}
	if taken, _ := takePeerScout(a, epoch, at); !taken {
		t.Fatal("the head of the line did not get its due turn")
	}
	waitForPeer(a)
	if taken, _ := takePeerScout(b, epoch, at.Add(time.Second)); taken {
		t.Fatal("a second scout while the first one's turn is live")
	}
	if !peerScoutDials(a, at.Add(time.Second)) {
		t.Fatal("the scout may not dial in its own turn")
	}
	if peerScoutDials(b, at.Add(time.Second)) {
		t.Fatal("a worker without the turn dialed while the peer is silent")
	}
	peerScoutDone(a, at.Add(time.Second), at.Add(3*time.Second))
	if taken, _ := takePeerScout(b, epoch, at.Add(6*time.Second)); taken {
		t.Fatal("the next turn came before the period since the last scout began")
	}
	next := at.Add(7 * time.Second)
	if taken, _ := takePeerScout(b, epoch, next); !taken {
		t.Fatal("the next in line did not get its turn")
	}

	// b never dials: past the lease its turn is lost, and c's comes.
	late := next.Add(darkScoutLease + time.Second)
	if taken, _ := takePeerScout(c, epoch, late); !taken {
		t.Fatal("a turn not dialed within the lease kept the others from theirs")
	}
	if peerScoutDials(b, late) {
		t.Fatal("a scout back past its lease dialed while the peer is silent")
	}

	// A reset (a move, a proxy start) empties the line: the workers of the
	// proxy before it must not stand at the head of the next one's.
	resetPeerSilence()
	epoch = peerSilenceEpoch()
	notePeerSilentBehind(orphanRelay1, epoch, late)
	notePeerSilentBehind(orphanRelay2, epoch, late)
	findsPeerSilent(silentPeer, 2, epoch, late.Add(-time.Minute), late)
	d := &stream{id: 4}
	waitForPeer(d)
	if taken, _ := takePeerScout(d, epoch, late.Add(time.Second)); !taken {
		t.Fatal("the line kept workers from before the reset at its head")
	}

	for silentFor, want := range map[time.Duration]time.Duration{
		0:                peerScoutPeriodFirst,
		59 * time.Second: peerScoutPeriodFirst,
		time.Minute:      peerScoutPeriodLater,
		5 * time.Minute:  peerScoutPeriodLong,
		time.Hour:        peerScoutPeriodLong,
	} {
		if got := peerScoutPeriod(silentFor); got != want {
			t.Errorf("silent for %v: period %v, want %v", silentFor, got, want)
		}
	}
}

// End to end, the field case of 2026-12-04/05: relays that allocate and grant
// the server permission, and a server that never answers through them. Once
// two relays have said so, the workers stop allocating and one at a time dials
// on the scout's period; when the server answers, every stream comes up.
//
// Without the verdict the four workers redial at 0.5-1 s, each moving to the
// relay its streak has not failed on: two more allocations each in the window
// below, eight in all.
func TestASilentServerIsDialedByOneWorkerAtATime(t *testing.T) {
	pinPeerScout(t, 3*time.Second)
	first, second := twoRelaySockets(t)
	a, b := startTestRelay(t, first, 0), startTestRelay(t, second, 0)
	allocations := func() int { return a.seen.count() + b.seen.count() }
	answer := make(chan struct{})
	peer := fakeRelay(t, answer)

	h := runWorkersAgainstPeer(t, 151, 4, []string{a.addr, b.addr}, peer)
	waitFor(t, "the verdict on the silent server", 10*time.Second, func() bool {
		return peerSilenceHolds(peerSilenceEpoch())
	})
	before := allocations()
	time.Sleep(6500 * time.Millisecond)
	if n := allocations() - before; n > 3 {
		t.Fatalf("%d allocations in 6.5s after the server was found silent, want the scouts' 2-3", n)
	}

	close(answer)
	waitFor(t, "all four streams up once the server answers", 15*time.Second, func() bool { return h.ready() == 4 })
	if peerSilenceHolds(peerSilenceEpoch()) {
		t.Fatal("the verdict outlived the server's answer")
	}
}
