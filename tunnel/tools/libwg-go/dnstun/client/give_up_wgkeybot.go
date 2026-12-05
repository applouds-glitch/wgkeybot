// wgkeybot (not upstream).

package client

import (
	"errors"
	"sync/atomic"
)

// noValidRoundsLimit ends Run once that many MTU rounds in a row found no
// resolver that carries the tunnel (ErrNoValidConnections); 0 keeps upstream's
// way, which retries every 5 s until cancelled. dnstun sets it
// (SetNoValidRoundsLimit).
//
// Why: in a user's log of 2026-12-04, on a mobile network that reset the
// connection to our API, every resolver failed every round: the ten built-in
// ones in about 0.15 s, the operator's two after 8 s. The client went on
// failing the same way for the caller's whole 45 s before the app said
// anything. Two rounds, not one: a round lost to a passing hiccup (a network
// change mid-round, a resolver slow to answer once) should not cost a session
// the next round would have had.
var noValidRoundsLimit atomic.Int32

// SetNoValidRoundsLimit sets noValidRoundsLimit; 0 turns it off.
func SetNoValidRoundsLimit(n int) { noValidRoundsLimit.Store(int32(n)) }

// ErrNoResolverWorks is Run's error when it gave up on noValidRoundsLimit.
var ErrNoResolverWorks = errors.New("no resolver carried the tunnel in consecutive mtu rounds")

// nextNoValidRounds counts the rounds in a row that ended in err: one more for
// ErrNoValidConnections, none left for any other outcome.
func nextNoValidRounds(rounds int, err error) int {
	if errors.Is(err, ErrNoValidConnections) {
		return rounds + 1
	}
	return 0
}

// giveUpNoValid reports whether rounds in a row without a resolver are enough
// to stop.
func giveUpNoValid(rounds int) bool {
	limit := int(noValidRoundsLimit.Load())
	return limit > 0 && rounds >= limit
}
