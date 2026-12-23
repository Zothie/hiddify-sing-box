package adaptive

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestFlapPenaltySkipsUnstableCandidate: candidate "a" connects fine but its
// tunnel dies immediately after promotion. After flapThreshold deaths inside
// the window the scheduler must stop settling on "a" — LastGood preference,
// scored selection and prewarm all skip it — and service must hand over to
// the stable "b". With every candidate flapping the penalty is ignored.
func TestFlapPenaltySkipsUnstableCandidate(t *testing.T) {
	var aConnects atomic.Int32
	cfg := Config{
		Candidates:     []Candidate{{ID: "a"}, {ID: "b"}},
		LastGood:       "a",
		AttemptTimeout: time.Second,
		Backoff:         time.Millisecond,
		MaxBackoff:      4 * time.Millisecond,
		FlapWindow:      10 * time.Second,
		FlapThreshold:   2,
	}
	cfg.Connect = func(ctx context.Context, cand Candidate) (Resource, error) {
		if cand.ID == "a" {
			aConnects.Add(1)
		}
		return resource(), nil
	}
	cfg.Verify = func(context.Context, Candidate, Resource) error { return nil }
	c, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()

	// Round 1: a (LastGood) serves and dies — flap 1 for a.
	r1 := acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "a" {
		t.Fatalf("expected LastGood a first, got %q", snap.ActiveID)
	}
	r1.Close()
	// Round 2: fairness floor picks untouched b; it serves and dies.
	r2 := acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "b" {
		t.Fatalf("expected fairness to try b, got %q", snap.ActiveID)
	}
	r2.Close()
	// Round 3: scores are equal (1 attempt, 0 failures each); config order
	// returns a, which now has 1 death (< threshold) — promoted again.
	r3 := acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "a" {
		t.Fatalf("expected a under threshold, got %q", snap.ActiveID)
	}
	before := aConnects.Load()
	// Death 2 crosses the threshold: a must never be settled on again
	// inside the window; service lands on b and stays there.
	r3.Close()
	r4 := acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "b" {
		t.Fatalf("expected flap penalty to hand over to b, got %q", snap.ActiveID)
	}
	time.Sleep(300 * time.Millisecond)
	r5 := acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "b" {
		t.Fatalf("service drifted back to %q inside flap window", snap.ActiveID)
	}
	if after := aConnects.Load(); after != before {
		t.Fatalf("flapping candidate dialed again inside window: %d -> %d", before, after)
	}
	_ = r4
	_ = r5
}
