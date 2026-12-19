/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayreset

// Measuring the balancer's servers anew after a network change.
//
// A subscription may carry several servers behind a balancer whose strategy
// (leastPing, leastLoad) reads the measurements of a burstObservatory. Those
// are averages over the last interval × sampling × 2 (several minutes), with
// failed pings left out of the average, so after a change from Wi-Fi to
// cellular the balancer goes on choosing by the network that was left — also
// a server the new network does not let through. Incy asks its core for a
// refresh at this moment too (read in its 2.7.8 binary, 2026-12-18). From the
// iOS client (09dfeed, 2026-12-18).
//
// Xray's own one-time check (BurstObservatory.Check) only adds one sample to
// the old ones, so the old ones are dropped first. Until the first server
// answers the balancer has nothing to choose from and uses its fallbackTag,
// or the default outbound without one — what it does in the first moments
// after every start as well.
//
// A config without a burstObservatory has nothing here. The plain
// "observatory" needs nothing: it keeps the latest result alone, not an
// average, and goes round its servers by itself.

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/observatory"
	xburst "github.com/xtls/xray-core/app/observatory/burst"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
)

// recheckPauses are the waits before each check. The first may come before
// the new network carries anything; with the old results dropped, a round in
// which nobody answered would leave the balancer without a server until the
// next scheduled ping, so it is repeated.
var recheckPauses = []time.Duration{0, 2 * time.Second, 5 * time.Second, 15 * time.Second}

// serverChecks is what a recheck needs of a running instance; fields so that
// a test can stand in for Xray.
type serverChecks struct {
	tags   func() []string         // the outbounds the observatory measures
	forget func()                  // drops every measurement
	check  func([]string)          // pings each once; returns when all are in
	alive  func(tags []string) int // how many have a ping that came back
}

var recheck struct {
	sync.Mutex
	checks *serverChecks
	cancel context.CancelFunc // of the recheck under way
}

// AttachServerChecks remembers the burst observatory of the instance that has
// just started, if it has one with servers to measure.
func AttachServerChecks(pb *core.Config, in *core.Instance) {
	setServerChecks(findServerChecks(pb, in))
}

// DetachServerChecks forgets it and ends a recheck under way: before the
// instance is closed.
func DetachServerChecks() { setServerChecks(nil) }

func setServerChecks(c *serverChecks) {
	recheck.Lock()
	defer recheck.Unlock()
	if recheck.cancel != nil {
		recheck.cancel()
		recheck.cancel = nil
	}
	recheck.checks = c
}

func findServerChecks(pb *core.Config, in *core.Instance) *serverChecks {
	var selector []string
	for _, app := range pb.App {
		msg, err := app.GetInstance()
		if err != nil {
			continue
		}
		if c, ok := msg.(*xburst.Config); ok {
			selector = c.SubjectSelector
		}
	}
	ob, ok := in.GetFeature(extension.ObservatoryType()).(*xburst.Observer)
	if !ok || len(selector) == 0 {
		return nil
	}
	hs, ok := in.GetFeature(outbound.ManagerType()).(outbound.HandlerSelector)
	if !ok {
		return nil
	}
	hp := healthPing(ob)
	return &serverChecks{
		tags: func() []string { return hs.Select(selector) },
		forget: func() {
			if hp != nil {
				hp.Cleanup(nil) // keeps the results of the tags it is given: none
			}
		},
		check: ob.Check,
		alive: func(tags []string) int { return aliveServers(ob, tags) },
	}
}

// healthPing is the observer's result store. Xray has no call that drops the
// results, only the store's exported Cleanup, and the field holding the store
// is unexported. nil when a later Xray has it no more: the recheck then only
// adds its samples (TestServersAreMeasuredAnewOnANetworkChange
// tells).
func healthPing(ob *xburst.Observer) *xburst.HealthPing {
	f := reflect.ValueOf(ob).Elem().FieldByName("hp")
	if !f.IsValid() || f.Type() != reflect.TypeFor[*xburst.HealthPing]() {
		return nil
	}
	return (*xburst.HealthPing)(f.UnsafePointer())
}

func aliveServers(ob extension.Observatory, tags []string) int {
	msg, err := ob.GetObservation(context.Background())
	if err != nil {
		return 0
	}
	res, ok := msg.(*observatory.ObservationResult)
	if !ok {
		return 0
	}
	alive := map[string]bool{}
	for _, s := range res.Status {
		alive[s.OutboundTag] = s.Alive
	}
	n := 0
	for _, t := range tags {
		if alive[t] {
			n++
		}
	}
	return n
}

// recheckServers starts a recheck in the background, in place of one still
// under way; without an observatory it does nothing.
func recheckServers() {
	recheck.Lock()
	defer recheck.Unlock()
	if recheck.checks == nil {
		return
	}
	if recheck.cancel != nil {
		recheck.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	recheck.cancel = cancel
	go recheck.checks.run(ctx)
}

func (c *serverChecks) run(ctx context.Context) {
	c.forget()
	var tags []string
	for _, pause := range recheckPauses {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		tags = c.tags()
		if len(tags) == 0 {
			return
		}
		c.check(tags)
		if ctx.Err() != nil {
			return
		}
		if n := c.alive(tags); n > 0 {
			// Counts only: a tag may name the server.
			logLine(fmt.Sprintf("servers measured anew on this network: %d of %d answer", n, len(tags)))
			return
		}
	}
	logLine(fmt.Sprintf("servers measured anew on this network: none of %d answers", len(tags)))
}
