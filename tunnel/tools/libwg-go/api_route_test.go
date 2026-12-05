/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun"
)

func TestAPIDirectWays(t *testing.T) {
	p, m := apiWayPrimary, apiWayMirror
	for _, tc := range []struct {
		name        string
		mirrorFirst bool
		override    string
		ourUp       bool
		want        []apiWay
	}{
		{"the API's address, then the mirror", false, "", false, []apiWay{p, m}},
		{"marked: the mirror first", true, "", false, []apiWay{m, p}},
		{"same with our tunnel up", true, "", true, []apiWay{m, p}},
		{"api=mirror", false, "mirror", false, []apiWay{m}},
		{"api=mirror over a mark", true, "mirror", true, []apiWay{m}},
		{"api=dnstun", false, "dnstun", false, nil},
		// The DNS tunnel is never asked with ours up: the override would leave
		// the request no way at all.
		{"api=dnstun with our tunnel up", false, "dnstun", true, []apiWay{p, m}},
	} {
		if got := apiDirectWays(tc.mirrorFirst, tc.override, tc.ourUp); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAPIOverrideFromLines(t *testing.T) {
	for in, want := range map[string]string{
		"streams=10\n api = mirror \n":     "mirror",
		"api=dnstun":                       "dnstun",
		"api=direct\nmirror\nx=api=mirror": "",
		"":                                 "",
	} {
		if got := apiOverrideFromLines([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func withAPIRouteDir(t *testing.T) string {
	t.Helper()
	prev := stateDirPath()
	dir := t.TempDir()
	setStateDir(dir)
	t.Cleanup(func() { setStateDir(prev) })
	return dir
}

// One failure of the API's own address puts the mirror first for a day; an
// answer from it lifts the mark at once (the user's call, 2026-12-05).
func TestAPIMirrorFirstMark(t *testing.T) {
	dir := withAPIRouteDir(t)
	now := time.Now()
	if apiMirrorFirst(now) {
		t.Fatal("the mirror first with no mark")
	}
	apiNotePrimary(false, now)
	if !apiMirrorFirst(now.Add(time.Minute)) || !apiMirrorFirst(now.Add(apiMirrorFirstFor-time.Second)) {
		t.Error("a fresh mark does not put the mirror first")
	}
	if apiMirrorFirst(now.Add(apiMirrorFirstFor)) {
		t.Error("the mark outlived apiMirrorFirstFor")
	}
	// The clock moved back past the mark.
	if apiMirrorFirst(now.Add(-time.Minute)) {
		t.Error("a mark from the future counts")
	}
	apiNotePrimary(true, now)
	if apiMirrorFirst(now) {
		t.Error("an answer did not lift the mark")
	}
	if _, err := os.Stat(filepath.Join(dir, apiRouteFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file stayed: %v", err)
	}

	// A file this build cannot read puts nothing first.
	for _, bad := range []string{"", "not json", `{"v":2,"primary_failed_ms":1}`, `{"v":1}`} {
		os.WriteFile(filepath.Join(dir, apiRouteFileName), []byte(bad), 0o600)
		if apiMirrorFirst(now) {
			t.Errorf("%q put the mirror first", bad)
		}
	}

	// No state dir yet: nothing is kept, nothing breaks.
	setStateDir("")
	apiNotePrimary(false, now)
	if apiMirrorFirst(now) {
		t.Error("a mark without a state dir")
	}
}

// waysAsked fakes the physical network: the API's address and the mirror
// answer as told (nil: no answer at all), and the URLs asked are kept in order.
func waysAsked(primary, mirror *int) (func(context.Context, string, map[string]string) (int, []byte, error), *[]string) {
	var asked []string
	return func(_ context.Context, target string, _ map[string]string) (int, []byte, error) {
		asked = append(asked, target)
		answer := primary
		if target == mirrorURL {
			answer = mirror
		} else if target != serverCredsURL {
			return 0, nil, errors.New("unknown address " + target)
		}
		if answer == nil {
			return 0, nil, errors.New("dial tcp: i/o timeout")
		}
		if *answer == 200 {
			return 200, []byte(okCreds), nil
		}
		return *answer, []byte(`{"error":"no creds"}`), nil
	}, &asked
}

func status(code int) *int { return &code }

var (
	primaryURL = serverCredsURL
	mirrorURL  = apiMirrorBase() + serverCredsPath
)

// A whitelist that drops the API's address but lets the CDN through: the
// mirror answers, the DNS tunnel is not started, and the next fetch asks the
// mirror first.
func TestServerCredsGoToTheMirrorWhenTheAPIsAddressGetsNoAnswer(t *testing.T) {
	direct, asked := waysAsked(nil, status(200))
	withServerSource(t, "tok", direct,
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was started although the mirror answered")
			return 0, nil, "", errors.New("unexpected")
		})
	if user, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil || user == "" {
		t.Fatalf("got %q, %v", user, err)
	}
	if !slices.Equal(*asked, []string{primaryURL, mirrorURL}) {
		t.Errorf("asked %v", *asked)
	}

	*asked = nil
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*asked, []string{mirrorURL}) {
		t.Errorf("after the API's address got no answer, asked %v", *asked)
	}
}

// The mirror's answer is the server's word, as the API's address's would be.
func TestAMirrorAnswerIsNotAskedAgainThroughTheTunnel(t *testing.T) {
	direct, _ := waysAsked(nil, status(503))
	tunnelAsked := false
	withServerSource(t, "tok", direct,
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			tunnelAsked = true
			return 200, []byte(okCreds), "udp", nil
		})
	_, _, _, _, err := fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerCredsUnavailable) || errors.Is(err, errServerUnreachable) || tunnelAsked {
		t.Errorf("err %v, tunnel asked %v", err, tunnelAsked)
	}
}

// The API's address answering, after the mirror got nothing, lifts the mark;
// with neither answering the DNS tunnel comes last.
func TestServerCredsMirrorFirstThenTheAPIsAddressThenTheDNSTunnel(t *testing.T) {
	direct, asked := waysAsked(status(200), nil)
	tunnelAsked := false
	withServerSource(t, "tok", direct,
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			tunnelAsked = true
			return 200, []byte(okCreds), "tcp", nil
		})
	apiNotePrimary(false, time.Now())
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*asked, []string{mirrorURL, primaryURL}) || tunnelAsked {
		t.Errorf("asked %v, tunnel %v", *asked, tunnelAsked)
	}
	if apiMirrorFirst(time.Now()) {
		t.Error("the API's address answered and the mark stayed")
	}

	none, asked := waysAsked(nil, nil)
	serverCredsDirect = none
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*asked, []string{primaryURL, mirrorURL}) || !tunnelAsked {
		t.Errorf("asked %v, tunnel %v", *asked, tunnelAsked)
	}
	if !apiMirrorFirst(time.Now()) {
		t.Error("no answer from the API's address and no mark")
	}
}

// A fetch cancelled during the wait says nothing about the network.
func TestACancelledFetchLeavesNoMark(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	withServerSource(t, "tok",
		func(context.Context, string, map[string]string) (int, []byte, error) {
			cancel()
			return 0, nil, context.Canceled
		},
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was started for a cancelled fetch")
			return 0, nil, "", errors.New("unexpected")
		})
	if _, _, _, _, err := fetchServerCreds(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	if apiMirrorFirst(time.Now()) {
		t.Error("a cancelled fetch marked the API's address")
	}
}

// Our tunnel up and carrying nothing: the API's address, then the mirror,
// both over the physical network, and still no DNS tunnel.
func TestWithOurTunnelUpTheMirrorFollowsTheDirectRequest(t *testing.T) {
	direct, asked := waysAsked(nil, status(200))
	withServerSource(t, "tok", direct,
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was started with our tunnel up")
			return 0, nil, "", errors.New("unexpected")
		})
	withOurTunnel(t, true, "10.2.0.1")
	serverCredsThroughOurs = func(context.Context, string, map[string]string, []string) (int, []byte, error) {
		return 0, nil, errors.New("dial tcp: i/o timeout")
	}
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*asked, []string{primaryURL, mirrorURL}) {
		t.Errorf("asked %v", *asked)
	}
	// The direct request went over the physical network: it counts.
	if !apiMirrorFirst(time.Now()) {
		t.Error("no mark after the API's address got no answer directly")
	}
}

// A start's groups fail together: each one's mark lands (before the lock, the
// second rename of the shared temp file found nothing; the Pixel, 2026-12-05).
func TestAPIMarksWrittenAtOnceAllLand(t *testing.T) {
	withAPIRouteDir(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := apiWriteMark(false, time.Now()); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if !apiMirrorFirst(time.Now()) {
		t.Error("no mark after concurrent failures")
	}
	if lifted, err := apiWriteMark(true, time.Now()); !lifted || err != nil {
		t.Errorf("lift: %v, %v", lifted, err)
	}
	if lifted, err := apiWriteMark(true, time.Now()); lifted || err != nil {
		t.Errorf("lift with no mark: %v, %v", lifted, err)
	}
}

// The mirror is built in, masked (dnstun.BuiltinMirror), and its failures do
// not name it: they reach the journal, in the log lines and the start's error.
func TestTheMirrorIsBuiltInAndItsErrorsDoNotNameIt(t *testing.T) {
	host, err := dnstun.BuiltinMirror()
	if err != nil || apiMirrorBase() != "https://"+host {
		t.Fatalf("no mirror built in: %v", err)
	}
	withServerSource(t, "tok",
		func(_ context.Context, target string, _ map[string]string) (int, []byte, error) {
			u, _ := url.Parse(target)
			return 0, nil, errors.New("dial tcp: lookup " + u.Hostname() + ": no such host")
		},
		func(context.Context, string, map[string]string) (int, []byte, string, error) {
			t.Error("the DNS tunnel was asked")
			return 0, nil, "", errors.New("unexpected")
		})
	// The API's address first, the mirror last: the error carried on is the mirror's.
	how, _, _, err := serverCredsDirectWays(context.Background(), nil, false)
	if how != "mirror" || err == nil || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(host)) ||
		!strings.Contains(err.Error(), "lookup <mirror>:") {
		t.Errorf("%s: %v", how, err)
	}
}
