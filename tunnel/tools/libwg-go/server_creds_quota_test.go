/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

// withCredsSource names source ("server" or "vk") for one test.
func withCredsSource(t *testing.T, source string) {
	t.Helper()
	prev := credsSource.Load()
	t.Cleanup(func() { credsSource.Store(prev) })
	setCredsSource(source, "tok", "2.9.0")
}

// outOfReach counts n ghosts of user's on relay, none of them live.
func outOfReach(user, relay string, n int, now time.Time) {
	for i := 0; i < n; i++ {
		noteOutOfReach(user, relay, nil, now)
	}
}

// Which 486s our own allocations explain: only from relays where the book
// holds some of ours on the same credential, live, as ghosts or released less
// than an allocation lifetime ago — and then every relay that answered 486.
func TestOurAllocationsExplainQuota(t *testing.T) {
	both := []string{orphanRelay1, orphanRelay2}
	timeout := writeErr(50486, syscall.ETIMEDOUT)
	only1 := newRaceError([]relayAttemptError{attemptErr(orphanRelay1, turnErr(stun.CodeAllocQuotaReached)), attemptErr(orphanRelay2, timeout)})
	twoRefuse := newRaceError([]relayAttemptError{attemptErr(orphanRelay1, turnErr(stun.CodeAllocQuotaReached)), attemptErr(orphanRelay2, turnErr(stun.CodeAllocQuotaReached))})

	cases := []struct {
		name  string
		setup func(now time.Time)
		err   error
		addrs []string
		at    time.Duration // when the 486 is judged, after setup
		keep  bool
		why   string
	}{
		{
			name:  "nothing of ours there",
			setup: func(time.Time) {},
			err:   quota486(), addrs: []string{orphanRelay1},
		},
		{
			name:  "a live allocation of ours",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			err:   quota486(), addrs: []string{orphanRelay1},
			keep: true, why: orphanRelay1 + ": 1 live",
		},
		{
			name:  "another credential's live allocation",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "bob", orphanRelay1) },
			err:   quota486(), addrs: []string{orphanRelay1},
		},
		{
			name:  "ghosts out of reach",
			setup: func(now time.Time) { outOfReach("alice", orphanRelay1, 3, now) },
			err:   quota486(), addrs: []string{orphanRelay1},
			keep: true, why: orphanRelay1 + ": 3 ghost(s)",
		},
		{
			name:  "ghosts whose mark ran out",
			setup: func(now time.Time) { outOfReach("alice", orphanRelay1, 3, now) },
			err:   quota486(), addrs: []string{orphanRelay1},
			at: orphanedAllocationLifetime,
		},
		{
			name:  "released a minute ago",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1).Close() },
			err:   quota486(), addrs: []string{orphanRelay1},
			at:   time.Minute,
			keep: true, why: orphanRelay1 + ": released 1m0s ago",
		},
		{
			name:  "released an allocation lifetime ago",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1).Close() },
			err:   quota486(), addrs: []string{orphanRelay1},
			at: orphanedAllocationLifetime + time.Second, // the release stamps its own clock, after now
		},
		{
			name:  "a 486 from our relay beside a silent one",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			err:   only1, addrs: both,
			keep: true, why: orphanRelay1 + ": 1 live",
		},
		{
			name:  "a 486 from our relay and from one with nothing of ours",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			err:   twoRefuse, addrs: both,
		},
		{
			name:  "an error that does not name the relay, ours on one of two",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			err:   quota486(), addrs: both,
		},
		{
			name: "an error that does not name the relay, ours on both",
			setup: func(now time.Time) {
				trackAllocation(&countingConn{}, "alice", orphanRelay1)
				outOfReach("alice", orphanRelay2, 1, now)
			},
			err: quota486(), addrs: both,
			keep: true, why: orphanRelay1 + ": 1 live",
		},
		{
			name:  "a 401 on a relay full of ours",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			err:   allocateErr(turnErr(stun.CodeUnauthorized)), addrs: []string{orphanRelay1},
		},
		{
			name:  "no error",
			setup: func(time.Time) { trackAllocation(&countingConn{}, "alice", orphanRelay1) },
			addrs: []string{orphanRelay1},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetAllocationBook(t)
			now := time.Now()
			c.setup(now)
			why, keep := ourAllocationsExplainQuota(c.err, "alice", c.addrs, now.Add(c.at))
			if keep != c.keep {
				t.Fatalf("keep = %v (%q), want %v", keep, why, c.keep)
			}
			if !strings.HasPrefix(why, c.why) {
				t.Fatalf("why = %q, want it to start with %q", why, c.why)
			}
		})
	}
}

// VK's 486 counts the account, not the credential: allocations of another of
// our credentials of the same account ("expiry:account") explain it as well
// as the credential's own (seen live on 2026-12-05 after a config moved to
// berlin2: a new credential of the same account was refused where the earlier
// one's ghosts sat, and rotated). Another account's explain nothing.
func TestOurAllocationsExplainQuotaByAccount(t *testing.T) {
	const (
		earlier = "1700000000:100000000000001"
		current = "1700021600:100000000000001" // the same account, a later expiry
		other   = "1700021600:100000000000002"
	)
	cases := []struct {
		name  string
		setup func(now time.Time)
		keep  bool
		why   string
	}{
		{
			name:  "the earlier credential's ghosts",
			setup: func(now time.Time) { outOfReach(earlier, orphanRelay1, 3, now) },
			keep:  true, why: orphanRelay1 + ": 3 ghost(s) for 10m0s more on another credential of the same VK account",
		},
		{
			name:  "the earlier credential's live allocation",
			setup: func(time.Time) { trackAllocation(&countingConn{}, earlier, orphanRelay1) },
			keep:  true, why: orphanRelay1 + ": 1 live on another credential of the same VK account",
		},
		{
			name: "live on both, counted together",
			setup: func(time.Time) {
				trackAllocation(&countingConn{}, earlier, orphanRelay1)
				trackAllocation(&countingConn{}, current, orphanRelay1)
			},
			keep: true, why: orphanRelay1 + ": 2 live",
		},
		{
			name:  "the earlier credential released there",
			setup: func(time.Time) { trackAllocation(&countingConn{}, earlier, orphanRelay1).Close() },
			keep:  true, why: orphanRelay1 + ": released 0s ago on another credential of the same VK account",
		},
		{
			name:  "another account's ghosts",
			setup: func(now time.Time) { outOfReach(other, orphanRelay1, 3, now) },
		},
		{
			name:  "the earlier credential's ghosts on another relay",
			setup: func(now time.Time) { outOfReach(earlier, orphanRelay2, 3, now) },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetAllocationBook(t)
			now := time.Now()
			c.setup(now)
			why, keep := ourAllocationsExplainQuota(quota486(), current, []string{orphanRelay1}, now)
			if keep != c.keep {
				t.Fatalf("keep = %v (%q), want %v", keep, why, c.keep)
			}
			if why != c.why {
				t.Fatalf("why = %q, want %q", why, c.why)
			}
		})
	}
}

func TestVKAccountOf(t *testing.T) {
	for user, want := range map[string]string{
		"1700000000:100000000000001": "100000000000001",
		"alice":                      "alice",
		"1700000000:":                "1700000000:",
		"":                           "",
	} {
		if got := vkAccountOf(user); got != want {
			t.Errorf("vkAccountOf(%q) = %q, want %q", user, got, want)
		}
	}
}

// The rule is for our server's credentials alone: VK's keep their rotation.
func TestOnlyServerCredsAreKeptOnOurOwnQuota(t *testing.T) {
	resetAllocationBook(t)
	trackAllocation(&countingConn{}, "alice", orphanRelay1)
	now := time.Now()

	withCredsSource(t, "vk")
	if _, keep := keepServerCredsOnQuota(quota486(), "alice", []string{orphanRelay1}, now); keep {
		t.Fatal("a VK credential was kept on a 486")
	}
	withCredsSource(t, "server")
	if _, keep := keepServerCredsOnQuota(quota486(), "alice", []string{orphanRelay1}, now); !keep {
		t.Fatal("our server's credential was not kept on a 486 our own allocation explains")
	}
	if _, keep := keepServerCredsOnQuota(quota486(), "alice", []string{orphanRelay2}, now); keep {
		t.Fatal("our server's credential was kept on a 486 from a relay with nothing of ours")
	}
}

// runQuotaWorker runs a worker whose relay refuses every Allocate with 486
// while another stream holds a live allocation of ours there on the same
// credential, and reports how many credentials it fetched within 2.5 s.
func runQuotaWorker(t *testing.T, group int, source string) (fetches int32, dials int) {
	t.Helper()
	return runQuotaWorkerAs(t, group, source, t.Name(), t.Name())
}

// runQuotaWorkerAs is runQuotaWorker with the live allocation held on
// credential held and the worker given credential user.
func runQuotaWorkerAs(t *testing.T, group int, source, held, user string) (fetches int32, dials int) {
	t.Helper()
	resetAllocationBook(t)
	resetNetworkAvailabilityForTest()
	t.Cleanup(resetNetworkAvailabilityForTest)
	mintBreaker = quotaBreaker{}
	t.Cleanup(func() { mintBreaker = quotaBreaker{} })
	withCredsSource(t, source)
	dropCredSlot(t, group)
	pc, _ := startInitialRefusalServer(t, 100, stun.CodeAllocQuotaReached)
	addr := pc.LocalAddr().String()
	trackAllocation(&countingConn{}, held, addr) // another stream's

	var n atomic.Int32
	fn := func(context.Context, string) (string, string, []string, int, error) {
		n.Add(1)
		return user, "pass", []string{addr}, 0, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := runWorkerAgainst(t, ctx, group, addr, fn)
	defer func() {
		cancel()
		<-done
	}()

	waitFor(t, "the first dial", 2*time.Second, func() bool { return pc.count() >= 1 })
	time.Sleep(2500 * time.Millisecond)
	return n.Load(), pc.count()
}

// The field case of 2026-12-04/05: a 486 on our server's credential from a
// relay full of our own allocations. The credential stays, and the worker sits
// out the quota cooldown on it instead of asking the server for another.
func TestWorkerKeepsServerCredsOnOurOwnQuota(t *testing.T) {
	fetches, dials := runQuotaWorker(t, 102, "server")
	if fetches != 1 {
		t.Fatalf("%d credential fetches, want our server's credential kept", fetches)
	}
	if dials != 1 {
		t.Fatalf("%d dials within 2.5s of the 486, want the quota cooldown", dials)
	}
}

// The case seen live on 2026-12-05: the worker's credential is new, and the
// allocation on the relay is an earlier credential's of the same account.
// The credential stays.
func TestWorkerKeepsServerCredsOnItsAccountsQuota(t *testing.T) {
	fetches, dials := runQuotaWorkerAs(t, 104, "server", "1700000000:"+t.Name(), "1700021600:"+t.Name())
	if fetches != 1 {
		t.Fatalf("%d credential fetches, want our server's credential kept", fetches)
	}
	if dials != 1 {
		t.Fatalf("%d dials within 2.5s of the 486, want the quota cooldown", dials)
	}
}

// Another account's allocation there explains nothing: the credential rotates.
func TestWorkerRotatesServerCredsOnAnotherAccountsQuota(t *testing.T) {
	fetches, _ := runQuotaWorkerAs(t, 105, "server", "1700000000:other", "1700021600:"+t.Name())
	if fetches < 2 {
		t.Fatalf("%d credential fetches, want the credential rotated", fetches)
	}
}

// The same 486 on a VK credential still rotates it, and the worker retries at
// once on the new one.
func TestWorkerRotatesVKCredsOnTheSameQuota(t *testing.T) {
	fetches, dials := runQuotaWorker(t, 103, "vk")
	if fetches != 2 {
		t.Fatalf("%d credential fetches, want the VK credential rotated once", fetches)
	}
	if dials < 2 {
		t.Fatalf("%d dials, want the retry on the new credential", dials)
	}
}
