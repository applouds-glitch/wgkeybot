/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// conflictLog collects the watch's own lines.
type conflictLog []string

func (l *conflictLog) logf(format string, args ...any) { *l = append(*l, fmt.Sprintf(format, args...)) }

// retryAnswered is one retry for silence and its response after rtt.
func retryAnswered(c *peerConflict, at time.Time, rtt time.Duration) {
	c.note(wgFormatRetrySilence, at)
	c.note(wgFormatResponse, at.Add(rtt))
}

// The Pixel's journal of 2026-11-14 02:31:34-02:40:34, a second phone up on the
// same config: the retries for silence, in seconds from the first, each
// answered within 0.11-0.45 s.
var conflict20261114 = []float64{0, 22.1, 38.0, 123.1, 144.6, 173.7, 203.4, 219.2, 235.0, 250.8, 266.5, 382.3, 413.6, 443.6, 479.3, 510.6, 540.0}

func TestSecondDeviceOnTheConfigIsFoundAndItsEndToo(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	start := time.Unix(1_800_000_000, 0)
	at := func(s float64) time.Time { return start.Add(time.Duration(s * float64(time.Second))) }

	for i, s := range conflict20261114 {
		retryAnswered(c, at(s), 250*time.Millisecond)
		got := c.seconds(at(s + 1))
		if i < peerConflictRetries-1 && got != 0 {
			t.Fatalf("a conflict after %d answered retries", i+1)
		}
		if i >= peerConflictRetries-1 && got == 0 {
			t.Fatalf("no conflict after %d answered retries in %v", i+1, at(s).Sub(start))
		}
	}
	found := conflict20261114[peerConflictRetries-1]
	if got := c.seconds(at(300)); got < int(300-found)-1 || got > int(300-found)+1 {
		t.Fatalf("at 300 s the conflict has lasted %d s, want ~%d", got, int(300-found))
	}
	if len(log) != 1 || !strings.Contains(log[0], "another device") {
		t.Fatalf("log = %q, want one line naming another device", log)
	}

	last := conflict20261114[len(conflict20261114)-1]
	if c.seconds(at(last+170)) == 0 {
		t.Fatal("the conflict ended within its window of the last taken-over handshake")
	}
	if c.seconds(at(last+0.25+peerConflictWindow.Seconds()+1)) != 0 {
		t.Fatalf("the conflict did not end %v after the last taken-over handshake", peerConflictWindow)
	}
	if len(log) != 2 || !strings.Contains(log[1], "is over") {
		t.Fatalf("log = %q, want the end said once", log)
	}
}

// The same journal on its quiet evening: one packet lost now and then. A retry
// for silence answered at once, hours apart, and a handshake that took two
// tries, are no second device.
func TestALostPacketNowAndThenIsNoConflict(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	// 20:04:10: the initiation went unanswered for 5 s, the second try answered.
	c.note(wgFormatHandshakeTimeout, start)
	c.note(wgFormatResponse, start.Add(200*time.Millisecond))
	// 22:04:14: one retry for silence, answered; and another two hours later.
	retryAnswered(c, start.Add(2*time.Hour), 300*time.Millisecond)
	retryAnswered(c, start.Add(4*time.Hour), 300*time.Millisecond)
	// Two close together are still not three.
	retryAnswered(c, start.Add(5*time.Hour), 300*time.Millisecond)
	retryAnswered(c, start.Add(5*time.Hour+40*time.Second), 300*time.Millisecond)
	if got := c.seconds(start.Add(5*time.Hour + time.Minute)); got != 0 {
		t.Fatalf("a conflict (%d s) from packets lost now and then", got)
	}
}

// A path that is down answers no handshake, however often WireGuard retries:
// that is the dark the relay layer already tells, not another device.
func TestUnansweredRetriesAreNoConflict(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	for i := 0; i < 10; i++ {
		at := start.Add(time.Duration(i) * 20 * time.Second)
		c.note(wgFormatRetrySilence, at)
		c.note(wgFormatHandshakeTimeout, at.Add(5*time.Second))
		c.note(wgFormatHandshakeTimeout, at.Add(10*time.Second))
	}
	// A response that comes only after a later try does not answer the retry.
	c.note(wgFormatResponse, start.Add(4*time.Minute))
	// Nor does one that took longer than peerConflictAnswerWithin.
	for i := 0; i < 5; i++ {
		at := start.Add(5*time.Minute + time.Duration(i)*20*time.Second)
		retryAnswered(c, at, 3*time.Second)
	}
	if got := c.seconds(start.Add(7 * time.Minute)); got != 0 {
		t.Fatalf("a conflict (%d s) from a path that did not answer", got)
	}
}

// Every WireGuard line passes the log thinner, and so the watch: the formats
// are read before the thinner drops or collapses anything.
func TestTheDeviceLogFeedsTheWatch(t *testing.T) {
	var out []string
	l := newWGLogThinner(func(s string) { out = append(out, s) }, func(s string) { out = append(out, s) })
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	l.watch = newPeerConflict(nil)
	peer := "peer(CnIG…8SDo)"
	for i := 0; i < peerConflictRetries; i++ {
		l.Verbosef(wgFormatRetrySilence, peer, 15)
		now = now.Add(250 * time.Millisecond)
		l.Verbosef(wgFormatResponse, peer)
		now = now.Add(20 * time.Second)
	}
	if l.watch.seconds(now) == 0 {
		t.Fatal("the lines that passed the thinner did not reach the watch")
	}
	if len(out) != 2*peerConflictRetries || !strings.Contains(out[0], "Retrying handshake because we stopped hearing back after 15 seconds") {
		t.Fatalf("the thinner's own output changed: %q", out)
	}
	// No watch: the thinner works as before.
	l2 := newWGLogThinner(func(string) {}, func(string) {})
	l2.Verbosef(wgFormatResponse, peer)
}

// The device that goes down takes its watch with it, and only its own.
func TestTheActiveWatchFollowsTheDevice(t *testing.T) {
	a, b := newPeerConflict(nil), newPeerConflict(nil)
	setActivePeerConflict(a)
	setActivePeerConflict(b) // the next device came up before the first went down
	clearActivePeerConflict(a)
	if still := activePeerConflict.Load(); still != b {
		t.Fatal("the old device's going down removed the new device's watch")
	}
	clearActivePeerConflict(b)
	if peerConflictSeconds(time.Now()) != 0 {
		t.Fatal("a conflict with no device up")
	}
}

// wgHandshake is a handshake message of ours as the uplink read loop sees it:
// an initiation (type 1, 148 bytes) or a response (type 2, 92 bytes) with
// sender index index.
func wgHandshake(typ byte, index uint32) []byte {
	n := 148
	if typ == 2 {
		n = 92
	}
	pkt := make([]byte, n)
	pkt[0] = typ
	binary.LittleEndian.PutUint32(pkt[4:8], index)
	return pkt
}

// The relay layer watching: our first initiation at start, and the journal of
// 2026-11-14 from past the grace on.
func watchedJournal(c *peerConflict, start time.Time) func(s float64) time.Time {
	c.noteUplink(wgHandshake(1, 0x1111), start)
	c.noteReceiver(0x1111, start.Add(time.Second))
	begin := start.Add(peerConflictForeignGrace + time.Minute)
	return func(s float64) time.Time { return begin.Add(time.Duration(s * float64(time.Second))) }
}

// The complaint of 2026-12-01: the notice now and then, while the server's
// endpoint for the key never moved. The same retries as a second device makes,
// answered at once, but everything the server sends comes sealed for a key of
// ours: loss on the way, said in the log, and no conflict.
func TestAnsweredRetriesWithOnlyOurIndicesAreLoss(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	at := watchedJournal(c, time.Unix(1_800_000_000, 0))
	index := uint32(0x2000)
	for _, s := range conflict20261114 {
		// Each retry for silence is a new initiation, a new index, and what
		// comes down after the response is sealed for it.
		index++
		c.noteUplink(wgHandshake(1, index), at(s))
		retryAnswered(c, at(s), 250*time.Millisecond)
		c.noteReceiver(index, at(s+0.5))
		if got := c.seconds(at(s + 1)); got != 0 {
			t.Fatalf("a conflict (%d s) at %v s from loss alone", got, s)
		}
	}
	if c.foreignN != 0 {
		t.Fatalf("%d of our own packets counted as foreign", c.foreignN)
	}
	if len(log) == 0 {
		t.Fatal("the answered retries were not said in the log")
	}
	for _, l := range log {
		if !strings.Contains(l, "lost on the way") {
			t.Fatalf("log = %q, want only loss lines", log)
		}
	}
	// Once a window at most: 540 s of the journal is three windows.
	if len(log) > 4 {
		t.Fatalf("%d loss lines in nine minutes: %q", len(log), log)
	}
}

// A second device: the same retries, and between them the server's packets
// sealed under the other device's index. Found at the third answered retry, as
// before.
func TestSecondDeviceIsFoundByAForeignIndex(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	at := watchedJournal(c, time.Unix(1_800_000_000, 0))
	index := uint32(0x2000)
	for i, s := range conflict20261114 {
		// Before our retry, while the other device held the session: what the
		// server sent to us came under its key.
		c.noteReceiver(0xdead0000+uint32(i), at(s-5))
		index++
		c.noteUplink(wgHandshake(1, index), at(s))
		retryAnswered(c, at(s), 250*time.Millisecond)
		c.noteReceiver(index, at(s+0.5))
		got := c.seconds(at(s + 1))
		if i < peerConflictRetries-1 && got != 0 {
			t.Fatalf("a conflict after %d answered retries", i+1)
		}
		if i >= peerConflictRetries-1 && got == 0 {
			t.Fatalf("no conflict after %d answered retries and foreign packets", i+1)
		}
	}
	if len(log) != 1 || !strings.Contains(log[0], "never made") || !strings.Contains(log[0], "another device") {
		t.Fatalf("log = %q, want one line naming the foreign key and another device", log)
	}
}

// The foreign packet may come after the retries: the conflict is found when it
// does, inside the window.
func TestAForeignIndexAfterTheRetriesFindsTheConflict(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	at := watchedJournal(c, time.Unix(1_800_000_000, 0))
	for _, s := range []float64{0, 20, 40} {
		retryAnswered(c, at(s), 250*time.Millisecond)
	}
	if c.seconds(at(41)) != 0 {
		t.Fatal("a conflict before any foreign packet")
	}
	c.noteReceiver(0xbeef, at(50))
	if c.seconds(at(51)) == 0 {
		t.Fatal("no conflict once a foreign packet joined three answered retries")
	}
	if len(log) != 2 || !strings.Contains(log[0], "lost on the way") || !strings.Contains(log[1], "another device") {
		t.Fatalf("log = %q, want the loss line, then the conflict", log)
	}
	// A foreign packet older than the window does not count for retries after it.
	c2 := newPeerConflict(nil)
	at2 := watchedJournal(c2, time.Unix(1_800_000_000, 0))
	c2.noteReceiver(0xbeef, at2(0))
	for _, s := range []float64{200, 220, 240} {
		retryAnswered(c2, at2(s), 250*time.Millisecond)
	}
	if c2.seconds(at2(241)) != 0 {
		t.Fatal("a foreign packet from before the window found the conflict")
	}
}

// Retries older than the window do not count for a foreign packet after it,
// even with no stats read in between to clear them (screen off).
func TestAForeignIndexAfterTheWindowFindsNoConflict(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	at := watchedJournal(c, time.Unix(1_800_000_000, 0))
	for _, s := range []float64{0, 20, 40} {
		retryAnswered(c, at(s), 250*time.Millisecond)
	}
	c.noteReceiver(0xbeef, at(40).Add(peerConflictWindow+30*time.Second))
	for _, line := range log {
		if strings.Contains(line, "in use on another device") {
			t.Fatalf("log = %q: retries from before the window found the conflict", log)
		}
	}
	if c.seconds(at(40).Add(peerConflictWindow+31*time.Second)) != 0 {
		t.Fatal("a conflict from retries older than the window")
	}
}

// Every index the server seals for after a handshake of ours is ours: the one
// before a rekey, a response of ours to the server's initiation, one from nine
// minutes back. Other datagrams name no index.
func TestOurIndicesAreNeverForeign(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	c.noteUplink(wgHandshake(1, 1), start)
	c.noteUplink(wgHandshake(2, 2), start.Add(2*time.Minute)) // the server initiated
	c.noteUplink(wgHandshake(1, 3), start.Add(9*time.Minute))
	for _, pkt := range [][]byte{
		make([]byte, 148), // type 0
		append([]byte{4, 0, 0, 0}, make([]byte, 28)...), // transport
		wgHandshake(1, 9)[:147],                         // short
		append(wgHandshake(2, 9), 0),                    // long
		{1, 1, 0, 0, 9, 0, 0, 0},                        // reserved bytes set
	} {
		if _, ok := wgOwnIndex(pkt); ok {
			t.Fatalf("an index read off %d bytes of type %d", len(pkt), pkt[0])
		}
	}
	bad := wgHandshake(1, 9)
	bad[1] = 1
	if _, ok := wgOwnIndex(bad); ok {
		t.Fatal("an index read off a message with its reserved bytes set")
	}
	at := start.Add(peerConflictForeignGrace + 9*time.Minute + 30*time.Second)
	for _, r := range []uint32{3, 1, 2, 3, 1} {
		c.noteReceiver(r, at)
	}
	if c.foreignN != 0 || !c.foreignLast.IsZero() {
		t.Fatalf("our own indices counted as foreign: %d", c.foreignN)
	}
	c.noteReceiver(9, at)
	if c.foreignN != 1 {
		t.Fatalf("foreign = %d after one packet under an index never ours", c.foreignN)
	}
}

// Right after the device came up the server may still send under the keypair
// of the app's last run, whose indices were never seen here: not counted.
func TestTheLastRunsKeypairIsNotForeign(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	c.noteReceiver(7, start) // before our first handshake message: nothing to tell by
	c.noteUplink(wgHandshake(1, 1), start.Add(time.Second))
	for s := 2; s < 60; s += 5 {
		c.noteReceiver(7, start.Add(time.Duration(s)*time.Second))
	}
	if c.foreignN != 0 {
		t.Fatalf("%d packets of the last run's keypair counted as foreign", c.foreignN)
	}
	c.noteReceiver(7, start.Add(time.Second+peerConflictForeignGrace))
	if c.foreignN != 1 {
		t.Fatal("a foreign index past the grace was not counted")
	}
}

// The index list stays bounded on a path down for long (an initiation every
// 5 s), and the newest index is still ours.
func TestOurIndicesStayBounded(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	for i := 0; i < 3*peerConflictOwnMax; i++ {
		c.noteUplink(wgHandshake(1, uint32(i)), start.Add(time.Duration(i)*time.Second))
	}
	if len(c.own) > peerConflictOwnMax {
		t.Fatalf("%d indices kept, at most %d", len(c.own), peerConflictOwnMax)
	}
	at := start.Add(time.Duration(3*peerConflictOwnMax) * time.Second)
	c.noteReceiver(uint32(3*peerConflictOwnMax-1), at)
	if c.foreignN != 0 {
		t.Fatal("the newest index of ours counted as foreign")
	}
}

// A sleep longer than peerConflictOwnKeep, by a clock that counts it. The
// initiation sent on waking does not drop the indices of the keypairs that
// were live when the phone slept: what the server sent under them is read from
// the sockets' buffers after it, and is ours.
func TestOurIndicesOutliveALongSleep(t *testing.T) {
	c := newPeerConflict(nil)
	start := time.Unix(1_800_000_000, 0)
	c.noteUplink(wgHandshake(1, 1), start)
	c.noteUplink(wgHandshake(1, 2), start.Add(2*time.Minute))
	woke := start.Add(2*time.Minute + peerConflictOwnKeep + 5*time.Minute)
	c.noteUplink(wgHandshake(1, 3), woke)
	for _, r := range []uint32{2, 1, 3} {
		c.noteReceiver(r, woke.Add(10*time.Millisecond))
	}
	if c.foreignN != 0 {
		t.Fatalf("%d packets buffered across a sleep counted as foreign", c.foreignN)
	}
	// The path down after it: an initiation every 5 s, and the old ones go.
	for i := 0; i < peerConflictOwnMin; i++ {
		c.noteUplink(wgHandshake(1, uint32(10+i)), woke.Add(time.Duration(i+1)*5*time.Second))
	}
	c.noteReceiver(1, woke.Add(time.Minute))
	if c.foreignN != 1 {
		t.Fatal("an index dropped for its age is still taken for ours")
	}
}

// The relay layer's calls reach the watch of the device that is up, and
// nothing when none is.
func TestTheRelayLayerFeedsTheActiveWatch(t *testing.T) {
	c := newPeerConflict(nil)
	setActivePeerConflict(c)
	defer clearActivePeerConflict(c)
	start := time.Unix(1_800_000_000, 0)
	peerConflictNoteUplink(wgHandshake(1, 5), start)
	peerConflictNoteUplink(make([]byte, 200), start) // data: not a handshake
	peerConflictNoteReceiver(5, start.Add(peerConflictForeignGrace+time.Second))
	peerConflictNoteReceiver(6, start.Add(peerConflictForeignGrace+time.Second))
	if len(c.own) != 1 || c.foreignN != 1 {
		t.Fatalf("own %d, foreign %d; want 1 and 1", len(c.own), c.foreignN)
	}
	clearActivePeerConflict(c)
	peerConflictNoteUplink(wgHandshake(1, 7), start)
	peerConflictNoteReceiver(8, start.Add(time.Hour))
	if len(c.own) != 1 || c.foreignN != 1 {
		t.Fatal("a watch no longer active still took packets")
	}
}

// sleptClock is what time.Now gives when the phone has been awake for mono
// since base and asleep for the rest of wall: the wall clock wall ahead, the
// monotonic reading only mono. time has no call for it, so the monotonic
// reading (the second word of a Time that carries one) is set by hand; the
// caller checks both clocks, so a change of that layout fails the test loudly.
func sleptClock(base time.Time, mono, wall time.Duration) time.Time {
	at := base.Add(wall)
	(*[2]int64)(unsafe.Pointer(&at))[1] -= int64(wall - mono)
	return at
}

// The journal of 2026-12-01: a dozing phone, a retry for silence at 13:37:40,
// 13:52:44 and 14:12:58, each answered at once. The monotonic clock stood
// while the phone slept and read the 35 minutes as one, which made a conflict
// of them; by the wall clock they are no three in three minutes.
func TestRetriesAcrossSleepAreCountedByTheWallClock(t *testing.T) {
	var log conflictLog
	c := newPeerConflict(log.logf)
	awake := time.Now() // carries a monotonic reading
	for i, wall := range []time.Duration{0, 15 * time.Minute, 35 * time.Minute} {
		mono := time.Duration(i) * 30 * time.Second
		at := sleptClock(awake, mono, wall)
		if at.Sub(awake) != mono || at.Round(0).Sub(awake.Round(0)) != wall {
			t.Fatalf("the test's clock: monotonic %v and wall %v, want %v and %v",
				at.Sub(awake), at.Round(0).Sub(awake.Round(0)), mono, wall)
		}
		retryAnswered(c, at, 100*time.Millisecond)
		if got := c.seconds(at.Add(time.Second)); got != 0 {
			t.Fatalf("a conflict (%d s) from retries %v apart by the wall clock", got, wall)
		}
	}
	if len(log) != 0 {
		t.Fatalf("log = %q, want nothing", log)
	}
}
