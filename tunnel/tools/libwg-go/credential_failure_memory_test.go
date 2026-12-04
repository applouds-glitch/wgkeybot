/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// errUnclassifiedJoin stands for the field case of 2026-12-03: an OK join error
// no rule knows, neither terminal nor a captcha. That one (1107 "9000:Call not
// found") is a dead call now (isOKCallGone); the next unknown one is this.
var errUnclassifiedJoin = vkCallsOKError("vchat.joinConversationByLink",
	map[string]interface{}{"error_code": float64(1199), "error_msg": "SOMETHING_NEW : nobody has seen this"})

// errOwnCallGone is the field error itself, as the classifier reads it now.
var errOwnCallGone = vkCallsOKError("vchat.joinConversationByLink",
	map[string]interface{}{"error_code": float64(1107), "error_msg": "EXTERNAL_API_ERROR : 9000:Call not found"})

func setupCredFailureTest(t *testing.T) {
	t.Helper()
	setupCredentialSemaphoreTest(t)
	resetNetworkSwitch(t)
	resetNetworkAvailabilityForTest()
	t.Cleanup(resetNetworkAvailabilityForTest)
	forgetCredFailures()
	t.Cleanup(forgetCredFailures)
}

// shrinkCredRetry sets the slot's backoff to base, doubling up to max, with no
// jitter, for this test.
func shrinkCredRetry(t *testing.T, base, max time.Duration) {
	t.Helper()
	prevBase, prevMax, prevJitter := credRetryBase, credRetryMax, credRetryJitter
	credRetryBase, credRetryMax, credRetryJitter = base, max, 0
	t.Cleanup(func() { credRetryBase, credRetryMax, credRetryJitter = prevBase, prevMax, prevJitter })
}

// countingFetch is a VK that answers every fetch with what next says, and
// counts the fetches.
type countingFetch struct {
	mu    sync.Mutex
	times []time.Time
	next  func(n int) (string, error) // the user, or why not; n counts from 1
}

func (c *countingFetch) fn(ctx context.Context, link string) (string, string, []string, int, error) {
	c.mu.Lock()
	c.times = append(c.times, time.Now())
	n := len(c.times)
	c.mu.Unlock()
	user, err := c.next(n)
	if err != nil {
		return "", "", nil, 0, err
	}
	return user, "pass", credsRelays, 0, nil
}

func (c *countingFetch) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.times)
}

func failingFetch(err error) *countingFetch {
	return &countingFetch{next: func(int) (string, error) { return "", err }}
}

// The field case: ten streams of one group, and the group's fetch fails with an
// error nobody has classified. The nine workers that waited on the slot's lock
// for that fetch get its failure back; they used to make a trip each, one after
// another, as soon as each got the lock.
func TestAGroupsWorkersMakeOneFetchForOneFailure(t *testing.T) {
	setupCredFailureTest(t)
	if isTerminalCredError(errUnclassifiedJoin) || isTransientVKCalls(errUnclassifiedJoin) {
		t.Fatalf("%v is classified; the case is an error no rule knows", errUnclassifiedJoin)
	}
	const workers = 10
	vk := &countingFetch{}
	entered, release := make(chan struct{}), make(chan struct{})
	vk.next = func(n int) (string, error) {
		if n == 1 {
			close(entered)
			<-release
		}
		return "", errUnclassifiedJoin
	}
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	call := func() {
		defer wg.Done()
		_, _, _, err := fetchCreds(context.Background(), "link", 0)
		errs <- err
	}
	globalGetCreds = func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
		return getCredsCached(ctx, link, streamID, vk.fn)
	}
	wg.Add(1)
	go call()
	awaitCredentialSignal(t, entered, "the group's fetch")
	for i := 1; i < workers; i++ {
		wg.Add(1)
		go call()
	}
	// The rest queue on the slot's lock behind the fetch, as they did in the
	// field; the outcome does not depend on it — one that comes later finds the
	// failure remembered all the same.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	if n := vk.count(); n != 1 {
		t.Fatalf("%d workers of one group made %d trips to VK for one failure, want 1", workers, n)
	}
	var own, shared int
	var retryAt time.Time
	for err := range errs {
		if !errors.Is(err, errUnclassifiedJoin) {
			t.Fatalf("a worker got %v, want the fetch's own error", err)
		}
		var failed *slotFetchError
		if !errors.As(err, &failed) {
			t.Fatalf("a worker got %v without the slot's backoff", err)
		}
		if failed.shared {
			shared++
		} else {
			own++
		}
		if retryAt.IsZero() {
			retryAt = failed.retryAt
		} else if !failed.retryAt.Equal(retryAt) {
			t.Fatalf("the workers were given different next trips: %v and %v", retryAt, failed.retryAt)
		}
		if failed.streak != 1 {
			t.Fatalf("streak %d after the first failure, want 1", failed.streak)
		}
	}
	if own != 1 || shared != workers-1 {
		t.Fatalf("%d workers made the trip, %d were handed its failure; want 1 and %d", own, shared, workers-1)
	}
	if wait := time.Until(retryAt); wait < credRetryBase-time.Second {
		t.Fatalf("the group's next trip is due in %v, want the first step of the backoff, %v", wait, credRetryBase)
	}
}

// The group keeps retrying as before, but as one: N workers looping in
// runWorker against a VK that keeps failing make one trip per step of the
// slot's backoff, not one each.
func TestAGroupsWorkersFetchOncePerStepOfTheSlotsBackoff(t *testing.T) {
	setupCredFailureTest(t)
	const base, max = 100 * time.Millisecond, 400 * time.Millisecond
	shrinkCredRetry(t, base, max)
	vk := failingFetch(errUnclassifiedJoin)
	globalGetCreds = func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
		return getCredsCached(ctx, link, streamID, vk.fn)
	}

	const workers = 10
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			runWorker(ctx, WorkerGroupConfig{GroupID: 0, Link: "link", UseUDP: true}, &stream{id: id}, 0)
		}(i)
	}
	// Steps of 100, 200, 400, 400 ms: trips at about 0, 0.1, 0.3, 0.7 and 1.1 s.
	time.Sleep(1200 * time.Millisecond)
	cancel()
	wg.Wait()

	vk.mu.Lock()
	times := append([]time.Time(nil), vk.times...)
	vk.mu.Unlock()
	t.Logf("%d workers, %d trips to VK in 1.2 s", workers, len(times))
	if len(times) < 2 {
		t.Fatalf("%d trips: the group never retried", len(times))
	}
	if len(times) > 5 {
		t.Fatalf("%d trips to VK in 1.2 s with a backoff of 100-400 ms: the workers went on their own", len(times))
	}
	for i := 1; i < len(times); i++ {
		step := min(base<<(i-1), max)
		if gap := times[i].Sub(times[i-1]); gap < step-10*time.Millisecond {
			t.Fatalf("trip %d came %v after the one before, want the slot's backoff step %v", i+1, gap, step)
		}
	}
}

// A success clears the memory: the next miss goes to VK at once, and a failure
// after it starts the backoff from its first step again.
func TestASuccessClearsTheSlotsFailureMemory(t *testing.T) {
	setupCredFailureTest(t)
	shrinkCredRetry(t, 30*time.Millisecond, 30*time.Millisecond)
	failing := true
	vk := &countingFetch{next: func(n int) (string, error) {
		if failing {
			return "", errUnclassifiedJoin
		}
		return "user-1", nil
	}}
	get := func() error {
		_, _, _, err := getCredsCached(context.Background(), "link", 0, vk.fn)
		return err
	}

	err := get()
	var failed *slotFetchError
	if !errors.As(err, &failed) || failed.shared {
		t.Fatalf("first fetch: %v, want the slot's own failure", err)
	}
	if err := get(); vk.count() != 1 || !errors.As(err, &failed) || !failed.shared {
		t.Fatalf("a second worker within the window: %d trips, %v; want 1 trip and the failure handed back", vk.count(), err)
	}

	time.Sleep(time.Until(failed.retryAt))
	failing = false
	if err := get(); err != nil || vk.count() != 2 {
		t.Fatalf("once the step was over: %d trips, %v; want a second trip and a credential", vk.count(), err)
	}
	cache := getStreamCache(0)
	cache.mutex.Lock()
	memory := cache.failure
	cache.mutex.Unlock()
	if memory.err != nil {
		t.Fatalf("the slot still remembers %v after a success", memory.err)
	}

	// The relay refuses the credential: the slot goes back to VK, which fails.
	refreshGroupCreds(0, "user-1")
	failing = true
	err = get()
	if vk.count() != 3 {
		t.Fatalf("a miss after a success made %d trips in all, want 3: nothing before the success may hold it back", vk.count())
	}
	if !errors.As(err, &failed) || failed.streak != 1 {
		t.Fatalf("the failure after a success: %v, want the backoff's first step again", err)
	}
}

// What the memory leaves to the rules that already pace it: a terminal error
// (the workers give up), a captcha (its global lockout), no network at all (the
// workers park), a stop. Each of these is fetched again by the next worker, as
// before.
func TestFailuresTheSlotDoesNotRemember(t *testing.T) {
	cases := []struct {
		name string
		err  error
		// during runs inside the fetch, before it fails; stop is the worker's
		// context being cancelled there.
		during func(stop context.CancelFunc)
	}{
		{name: "call unavailable", err: callUnavailablef("call ended")},
		{name: "own call gone at the join", err: errOwnCallGone},
		{name: "call requires auth", err: errCallRequiresAuth},
		{name: "account rejected", err: vkAccountRejectedf("web_token: %s", "no session")},
		{name: "captcha unsolved", err: errCaptchaUnsolved},
		{name: "captcha lockout", err: errCaptchaLockout},
		{name: "no network", err: errors.New("dial tcp: network is unreachable"),
			during: func(context.CancelFunc) { setPhysicalPath(false) }},
		{name: "stop", err: context.Canceled, during: func(stop context.CancelFunc) { stop() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupCredFailureTest(t)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			vk := &countingFetch{next: func(int) (string, error) {
				if tc.during != nil {
					tc.during(stop)
				}
				return "", tc.err
			}}
			_, _, _, err := getCredsCached(ctx, "link", 0, vk.fn)
			var failed *slotFetchError
			if errors.As(err, &failed) {
				t.Fatalf("%v went into the slot's memory", err)
			}
			resetNetworkAvailabilityForTest()
			getCredsCached(context.Background(), "link", 0, vk.fn)
			if vk.count() != 2 {
				t.Fatalf("%d trips, want 2: the next worker fetches again, as before", vk.count())
			}
		})
	}
}

// The memory holds only while the fetch's own circumstances do: another
// network, another link or another start each let the next worker go to VK.
func TestTheSlotsFailureMemoryEndsWithItsCircumstances(t *testing.T) {
	setupCredFailureTest(t)
	noteNetworkSwitch(switchNetA)
	vk := failingFetch(errUnclassifiedJoin)
	get := func(link string) *slotFetchError {
		t.Helper()
		_, _, _, err := getCredsCached(context.Background(), link, 0, vk.fn)
		var failed *slotFetchError
		if !errors.As(err, &failed) {
			t.Fatalf("got %v, want a failure the slot remembers", err)
		}
		return failed
	}

	get("link")
	if f := get("link"); !f.shared || vk.count() != 1 {
		t.Fatalf("same network, link and start: %d trips, shared=%v; want the failure handed back", vk.count(), f.shared)
	}

	noteNetworkSwitch(switchNetB)
	if f := get("link"); f.shared || vk.count() != 2 {
		t.Fatalf("after a move to another network: %d trips, shared=%v; want a trip", vk.count(), f.shared)
	} else if f.streak != 2 {
		t.Fatalf("streak %d after a network change, want 2: VK refusing on both keeps the backoff growing", f.streak)
	}
	if f := get("link"); !f.shared || vk.count() != 2 {
		t.Fatalf("on the new network: %d trips, shared=%v; want its failure handed back", vk.count(), f.shared)
	}

	if f := get("other-link"); f.shared || vk.count() != 3 || f.streak != 1 {
		t.Fatalf("another link: %d trips, shared=%v, streak %d; want a trip of its own, streak 1", vk.count(), f.shared, f.streak)
	}

	forgetCredFailures() // a new start (wgTurnProxyStart)
	if f := get("other-link"); f.shared || vk.count() != 4 || f.streak != 1 {
		t.Fatalf("after a new start: %d trips, shared=%v, streak %d; want a trip, streak 1", vk.count(), f.shared, f.streak)
	}
}

// A worker handed a failure waits for the group's next trip, not for a backoff
// of its own: it neither goes to VK before the trip is due nor sleeps a step of
// its own after it.
func TestAWorkerHandedTheGroupsFailureWaitsForItsNextTrip(t *testing.T) {
	setupCredFailureTest(t)
	shrinkCredRetry(t, 300*time.Millisecond, 300*time.Millisecond)
	var trips atomic.Int32
	vk := &countingFetch{next: func(n int) (string, error) {
		trips.Add(1)
		return "", errUnclassifiedJoin
	}}
	globalGetCreds = func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
		return getCredsCached(ctx, link, streamID, vk.fn)
	}
	// The group's fetch failed a moment ago, before this worker came.
	if _, _, _, err := fetchCreds(context.Background(), "link", 0); err == nil {
		t.Fatal("the group's fetch succeeded")
	}
	cache := getStreamCache(0)
	cache.mutex.Lock()
	retryAt := cache.failure.retryAt
	cache.mutex.Unlock()

	// The worker comes halfway through the step: on a backoff of its own it
	// would go to VK half a step after the group's trip was due.
	time.Sleep(150 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWorker(ctx, WorkerGroupConfig{GroupID: 0, Link: "link", UseUDP: true}, &stream{id: 1}, 0)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for trips.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	vk.mu.Lock()
	times := append([]time.Time(nil), vk.times...)
	vk.mu.Unlock()
	if len(times) < 2 {
		t.Fatal("the worker never went to VK again")
	}
	if early := retryAt.Sub(times[1]); early > 0 {
		t.Fatalf("the worker went to VK %v before the group's next trip was due", early)
	}
	if late := times[1].Sub(retryAt); late > 75*time.Millisecond {
		t.Fatalf("the worker went to VK %v after the group's next trip was due: it waited on a backoff of its own", late)
	}
}
