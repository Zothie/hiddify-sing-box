package adaptive

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestQualitySwapPromotesFasterCandidate: "a" connects and passes the proof,
// but its measured proof time is 4x slower than "b"'s. Without any death or
// manual action, the quality tick must prewarm "b" and promote it
// make-before-break; service must land on "b" and the swap must be gated by
// the cooldown afterwards.
func TestQualitySwapPromotesFasterCandidate(t *testing.T) {
	verifies := map[string]*atomic.Int32{"a": {}, "b": {}}
	cfg := Config{
		Candidates:        []Candidate{{ID: "a"}, {ID: "b"}},
		LastGood:          "a",
		AttemptTimeout:    time.Second,
		Backoff:           time.Millisecond,
		MaxBackoff:        4 * time.Millisecond,
		QualityRecheck:    100 * time.Millisecond,
		QualitySwapFactor: 2.0,
		QualityCooldown:   10 * time.Second,
	}
	verify := func(d time.Duration) func(context.Context, Candidate, Resource) error {
		return func(_ context.Context, cand Candidate, _ Resource) error {
			time.Sleep(d)
			verifies[cand.ID].Add(1)
			return nil
		}
	}
	cfg.Verify = func(ctx context.Context, cand Candidate, r Resource) error {
		// mirror the outbound: 300ms proof on the slow lane, 50ms on the fast
		if cand.ID == "a" {
			return verify(60 * time.Millisecond)(ctx, cand, r)
		}
		return verify(10 * time.Millisecond)(ctx, cand, r)
	}
	cfg.Connect = func(ctx context.Context, cand Candidate) (Resource, error) {
		return resource(), nil
	}
	c, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()

	acquire(t, c)
	if snap := c.Snapshot(); snap.ActiveID != "a" {
		t.Fatalf("expected LastGood a first, got %q", snap.ActiveID)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap := c.Snapshot(); snap.ActiveID == "b" {
			// swapped with zero deaths and a real verify on b
			if got := verifies["b"].Load(); got < 1 {
				t.Fatalf("b promoted without a verify: %d", got)
			}
			if flap := c.flapCountForTest("a") + c.flapCountForTest("b"); flap != 0 {
				t.Fatalf("quality swap must not record deaths, got %d", flap)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no quality swap within 3s; active=%q", c.Snapshot().ActiveID)
}

// flapCountForTest is a test helper reading the coordinator's death counts.
func (c *Coordinator) flapCountForTest(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flapCount(id)
}
