// wgkeybot (not upstream).

package client

import (
	"errors"
	"fmt"
	"testing"
)

func TestNoValidRoundsCountOnlyRoundsWithoutAResolver(t *testing.T) {
	rounds := nextNoValidRounds(0, ErrNoValidConnections)
	rounds = nextNoValidRounds(rounds, fmt.Errorf("wrapped: %w", ErrNoValidConnections))
	if rounds != 2 {
		t.Fatalf("two rounds without a resolver counted %d", rounds)
	}
	// Any other outcome, a success or a cancelled round, starts the count over.
	if nextNoValidRounds(rounds, nil) != 0 || nextNoValidRounds(rounds, errors.New("cancelled")) != 0 {
		t.Error("the count survived a round that was not a failure of every resolver")
	}
}

func TestGiveUpNoValidFollowsTheLimit(t *testing.T) {
	defer SetNoValidRoundsLimit(int(noValidRoundsLimit.Load()))

	SetNoValidRoundsLimit(0)
	if giveUpNoValid(100) {
		t.Error("limit 0 gave up: upstream retries until cancelled")
	}
	SetNoValidRoundsLimit(2)
	if giveUpNoValid(1) || !giveUpNoValid(2) || !giveUpNoValid(3) {
		t.Error("limit 2: not after one round, after two")
	}
}
