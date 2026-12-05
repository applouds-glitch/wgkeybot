package dnsgate

import (
	"log"
	"testing"
	"time"
)

func testLogger(t *testing.T) *log.Logger {
	var buf syncBuffer
	t.Cleanup(func() {
		if s := buf.String(); s != "" {
			t.Log("gate:\n" + s)
		}
	})
	return log.New(&buf, "", 0)
}

func TestFlowWindowStartsAtTheInitialWindow(t *testing.T) {
	var f FlowWindow
	now := time.Unix(1000, 0)
	sent := 0
	for f.Admit(1000, now) {
		sent += 1000
	}
	if sent != flowInitial/1000*1000 {
		t.Errorf("admitted %d bytes, want %d", sent, flowInitial/1000*1000)
	}
	if !f.Admit(100, now) {
		t.Error("a small packet is refused while the window is only just full")
	}
}

func TestFlowWindowFollowsTheDeliveryRate(t *testing.T) {
	var f FlowWindow
	now := time.Unix(1000, 0)
	// 8 KB/s delivered for 5 s, the sender always ahead of what is delivered.
	acked := uint64(0)
	for step := 0; step < 10; step++ {
		for f.Admit(1000, now) {
		}
		now = now.Add(500 * time.Millisecond)
		acked += 4000
		f.Ack(acked, now)
	}
	w, _, _ := f.State(now)
	want := int(8000 * flowTarget.Seconds())
	if w < want*9/10 || w > want*11/10 {
		t.Errorf("window %d, want about %d", w, want)
	}
	// Remembered for rateMemory, then back to the initial window.
	if w2, _, _ := f.State(now.Add(rateMemory - time.Second)); w2 != w {
		t.Errorf("window %d a little later, want %d", w2, w)
	}
	if w3, _, _ := f.State(now.Add(rateMemory + time.Second)); w3 != flowInitial {
		t.Errorf("window %d once the samples are old, want %d", w3, flowInitial)
	}
}

func TestFlowWindowDoesNotCountAnIdleStretch(t *testing.T) {
	var f FlowWindow
	now := time.Unix(1000, 0)
	f.Admit(1000, now)
	f.Ack(1000, now.Add(200*time.Millisecond))
	// A minute idle, then one datagram acknowledged in 300 ms.
	now = now.Add(time.Minute)
	f.Admit(1000, now)
	f.Ack(2000, now.Add(600*time.Millisecond))
	if w, _, _ := f.State(now.Add(time.Second)); w != flowMin && w < 1000 {
		t.Errorf("window %d", w)
	}
	// The sample is 1000 B over 0.6 s, not 1000 B over a minute.
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.samples) != 1 || f.samples[0].bps < 1500 {
		t.Errorf("samples %+v, want one of about 1667 B/s", f.samples)
	}
}

func TestFlowWindowBelievesNoAckBeyondWhatWasSent(t *testing.T) {
	var f FlowWindow
	now := time.Unix(1000, 0)
	f.Admit(1000, now)
	f.Ack(1<<40, now.Add(time.Second))
	if _, inFlight, _ := f.State(now); inFlight != 0 {
		t.Errorf("in flight %d", inFlight)
	}
	f.Admit(1000, now)
	if _, inFlight, _ := f.State(now); inFlight != 1000 {
		t.Errorf("in flight %d after one more datagram", inFlight)
	}
}
