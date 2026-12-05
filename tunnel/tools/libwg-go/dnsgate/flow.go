package dnsgate

import (
	"sync"
	"time"
)

// FlowWindow bounds the bytes one side has in flight on the stream: DATA it
// wrote that the far end has not acknowledged yet. Without it nothing between
// a WireGuard socket and the DNS answers holds a datagram back: the tunnel's
// own ARQ admits about 800 segments a session (ARQ_WINDOW_SIZE 1000 on the
// server, of up to 500 bytes each), and the sockets in between hold more, so a
// download over a link of a few kilobytes a second would queue minutes of
// data, and a messenger's next message would wait behind it. A datagram that
// does not fit is dropped instead, which TCP inside the tunnel reads as the
// loss it is and slows down for.
//
// The window is the delivery rate times flowTarget: the most delivered per
// second in the last rateMemory, measured over the stretches when something
// was in flight (an idle stretch says nothing about the link). Small packets
// get flowSmallSlack on top: WireGuard handshakes and keepalives, and the ACKs
// of TCP inside the tunnel, which the other direction's throughput waits on.
type FlowWindow struct {
	mu        sync.Mutex
	sent      uint64
	acked     uint64
	markAt    time.Time // start of the current busy stretch's sample
	markAcked uint64
	samples   []rateSample
	dropped   uint64
}

type rateSample struct {
	at  time.Time
	bps float64
}

// Vars, not consts: tests shrink them.
var (
	flowInitial    = 8 << 10
	flowMin        = 4 << 10
	flowMax        = 256 << 10
	flowTarget     = 3 * time.Second
	flowSmall      = 256
	flowSmallSlack = 4 << 10
	rateSampleMin  = 500 * time.Millisecond
	rateMemory     = 30 * time.Second
)

const maxRateSamples = 64

// Admit takes n bytes into flight if they fit, and says whether they did.
func (f *FlowWindow) Admit(n int, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	inFlight := f.sent - f.acked
	limit := uint64(f.windowLocked(now))
	if n <= flowSmall {
		limit += uint64(flowSmallSlack)
	}
	if inFlight+uint64(n) > limit {
		f.dropped++
		return false
	}
	if inFlight == 0 {
		// A busy stretch starts: the rate is measured from here, not from the
		// last ACK before an idle minute.
		f.markAt, f.markAcked = now, f.acked
	}
	f.sent += uint64(n)
	return true
}

// Ack takes the far end's count of DATA bytes delivered.
func (f *FlowWindow) Ack(total uint64, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if total > f.sent {
		total = f.sent // a far end that counts what was never sent is not believed
	}
	if total <= f.acked {
		return
	}
	f.acked = total
	if f.markAt.IsZero() {
		f.markAt, f.markAcked = now, total
		return
	}
	if dt := now.Sub(f.markAt); dt >= rateSampleMin {
		f.addSampleLocked(now, float64(total-f.markAcked)/dt.Seconds())
		f.markAt, f.markAcked = now, total
	}
}

func (f *FlowWindow) addSampleLocked(now time.Time, bps float64) {
	keep := f.samples[:0]
	for _, s := range f.samples {
		if now.Sub(s.at) <= rateMemory {
			keep = append(keep, s)
		}
	}
	if len(keep) >= maxRateSamples {
		keep = append(keep[:0], keep[1:]...)
	}
	f.samples = append(keep, rateSample{now, bps})
}

func (f *FlowWindow) windowLocked(now time.Time) int {
	best := 0.0
	for _, s := range f.samples {
		if now.Sub(s.at) <= rateMemory && s.bps > best {
			best = s.bps
		}
	}
	if best == 0 {
		return flowInitial
	}
	w := int(best * flowTarget.Seconds())
	return min(max(w, flowMin), flowMax)
}

// State is the window, what is in flight and how many datagrams were dropped,
// for the log.
func (f *FlowWindow) State(now time.Time) (window, inFlight int, dropped uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.windowLocked(now), int(f.sent - f.acked), f.dropped
}
