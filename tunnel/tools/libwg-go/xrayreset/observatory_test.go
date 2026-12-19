/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xburst "github.com/xtls/xray-core/app/observatory/burst"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"

	_ "golang.zx2c4.com/wireguard/android/xraydistro"
)

// pingServer answers the observatory's pings while up, and drops the
// connection while not.
func pingServer(t *testing.T, up *atomic.Bool) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// A real instance with two servers behind a leastPing balancer: on one
// network only a answers, on the next only b. The balancer moves to b at
// once, not when a's old answers have run out (hours, here), and goes on
// trying when the new network carries nothing at first.
func TestServersAreMeasuredAnewOnANetworkChange(t *testing.T) {
	prev := recheckPauses
	recheckPauses = []time.Duration{0, 100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond, time.Second}
	t.Cleanup(func() { recheckPauses = prev })
	freshNetwork(t)
	var mu sync.Mutex
	var log []string
	SetLogger(func(l string) { mu.Lock(); log = append(log, l); mu.Unlock() })
	lines := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(log) }
	SetNetwork(701)

	var aUp, bUp atomic.Bool
	aUp.Store(true)
	a, b := pingServer(t, &aUp), pingServer(t, &bUp)
	config := fmt.Sprintf(`{
	"log":{"loglevel":"warning"},
	"outbounds":[
		{"protocol":"freedom","tag":"direct"},
		{"protocol":"freedom","tag":"srv-a","settings":{"redirect":%q}},
		{"protocol":"freedom","tag":"srv-b","settings":{"redirect":%q}}],
	"burstObservatory":{"subjectSelector":["srv-"],"pingConfig":{
		"destination":"http://192.0.2.1/ping","interval":"1h","sampling":3,"timeout":"2s"}},
	"routing":{"balancers":[{"tag":"best","selector":["srv-"],"strategy":{"type":"leastPing"}}]}}`, a, b)
	// As the runtime starts one (xrayStart), without a tun inbound.
	pb, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	AttachServerChecks(pb, inst)
	defer DetachServerChecks()

	ob, ok := inst.GetFeature(extension.ObservatoryType()).(*xburst.Observer)
	if !ok {
		t.Fatal("no burst observatory in the instance")
	}
	if healthPing(ob) == nil {
		t.Fatal("the observer's result store is not where healthPing looks")
	}
	router, ok := inst.GetFeature(routing.RouterType()).(routing.BalancerPrincipleTarget)
	if !ok {
		t.Fatal("the router names no balancer targets")
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for range 500 {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("never: %s; lines %q", what, lines())
	}
	best := func(tag string) func() bool {
		return func() bool {
			got, err := router.GetPrincipleTarget("best")
			return err == nil && slices.Equal(got, []string{tag})
		}
	}
	waitFor("a chosen on the first network", best("srv-a"))
	aUp.Store(false)
	SetNetwork(702)
	time.Sleep(50 * time.Millisecond)
	bUp.Store(true)
	waitFor("b chosen on the new network", best("srv-b"))
	if aliveServers(ob, []string{"srv-a"}) != 0 {
		t.Error("a's answers on the old network are still counted")
	}
	waitFor("the line", func() bool {
		return slices.ContainsFunc(lines(), func(l string) bool {
			return strings.HasSuffix(l, "servers measured anew on this network: 1 of 2 answer")
		})
	})

	// The same network back after "none" measures nothing.
	recheck.Lock()
	recheck.checks.check = func([]string) { t.Error("measured on the same network") }
	recheck.Unlock()
	SetNetwork(0)
	SetNetwork(702)
	time.Sleep(50 * time.Millisecond)

	DetachServerChecks()
	if recheck.checks != nil || recheck.cancel != nil {
		t.Error("the observatory is kept after the stop")
	}
}

// A newer change takes the place of a recheck under way, Stop ends it, and
// without an observatory there is none.
func TestRecheckIsReplacedAndStopped(t *testing.T) {
	prev := recheckPauses
	recheckPauses = []time.Duration{0, time.Hour}
	t.Cleanup(func() { recheckPauses = prev; setServerChecks(nil) })
	var forgets, checks atomic.Int32
	setServerChecks(&serverChecks{
		tags:   func() []string { return []string{"x"} },
		forget: func() { forgets.Add(1) },
		check:  func([]string) { checks.Add(1) },
		alive:  func([]string) int { return 0 },
	})
	for i := range int32(3) {
		recheckServers()
		for range 200 {
			if checks.Load() == i+1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if forgets.Load() != i+1 || checks.Load() != i+1 {
			t.Fatalf("change %d: %d forgets, %d checks", i+1, forgets.Load(), checks.Load())
		}
	}
	setServerChecks(nil)
	recheckServers()
	time.Sleep(20 * time.Millisecond)
	if checks.Load() != 3 {
		t.Errorf("%d checks after Stop, want 3", checks.Load())
	}
}
