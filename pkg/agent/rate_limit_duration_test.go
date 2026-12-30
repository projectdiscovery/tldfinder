package agent

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/tldfinder/pkg/source"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// newTestCustomRateLimitWithDurations is newTestCustomRateLimit with a
// Durations map, as NewRunner builds it.
func newTestCustomRateLimitWithDurations() *CustomRateLimit {
	custom := newTestCustomRateLimit()
	custom.Durations = mapsutil.SyncLockMap[string, time.Duration]{
		Map: make(map[string]time.Duration),
	}
	return custom
}

// windowStillClosedAfter takes the only token of a limit of 1 and reports
// whether no token is back after wait, which tells the window of the limiter.
func windowStillClosedAfter(t *testing.T, globalRateLimit int, custom *CustomRateLimit, wait time.Duration) bool {
	t.Helper()
	a := &Agent{sources: []source.Source{&fakeSource{name: "example"}}}
	mrl, err := a.buildMultiRateLimiter(context.Background(), globalRateLimit, custom)
	if err != nil {
		t.Fatalf("could not build multi rate limiter: %s", err)
	}
	defer mrl.Stop()

	if limit, err := mrl.GetLimit("example"); err != nil || limit != 1 {
		t.Fatalf("want a limit of 1, got %d (err %v)", limit, err)
	}
	if err := mrl.Take("example"); err != nil {
		t.Fatalf("could not take a token: %s", err)
	}
	if mrl.CanTake("example") {
		t.Fatalf("a limit of 1 must have no token left after one take")
	}
	time.Sleep(wait)
	return !mrl.CanTake("example")
}

// A per-source limit such as 1/m must use its own window, not one second.
func TestBuildMultiRateLimiterUsesPerSourceDuration(t *testing.T) {
	custom := newTestCustomRateLimitWithDurations()
	if err := custom.Custom.Set("example", 1); err != nil {
		t.Fatalf("could not set custom limit: %s", err)
	}
	if err := custom.Durations.Set("example", time.Minute); err != nil {
		t.Fatalf("could not set custom duration: %s", err)
	}

	if !windowStillClosedAfter(t, 100, custom, 1200*time.Millisecond) {
		t.Fatalf("a 1/m per-source limit refilled after about a second: its duration was ignored")
	}
}

// Without a duration, or with a zero one, a per-source count is per second.
// This is how a CustomRateLimit built with only Custom behaves.
func TestBuildMultiRateLimiterMissingDurationIsPerSecond(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  bool
	}{
		{name: "missing"},
		{name: "zero", set: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custom := newTestCustomRateLimit()
			if tc.set {
				custom = newTestCustomRateLimitWithDurations()
			}
			if err := custom.Custom.Set("example", 1); err != nil {
				t.Fatalf("could not set custom limit: %s", err)
			}
			if tc.set {
				if err := custom.Durations.Set("example", 0); err != nil {
					t.Fatalf("could not set custom duration: %s", err)
				}
			}

			if windowStillClosedAfter(t, 100, custom, 1200*time.Millisecond) {
				t.Fatalf("a per-source limit without a duration must refill after one second")
			}
		})
	}
}

// The global limit stays per second, even when a duration is set for a
// source whose count is zero and so does not override the global limit.
func TestBuildMultiRateLimiterGlobalLimitIsPerSecond(t *testing.T) {
	custom := newTestCustomRateLimitWithDurations()
	if err := custom.Custom.Set("example", 0); err != nil {
		t.Fatalf("could not set custom limit: %s", err)
	}
	if err := custom.Durations.Set("example", time.Minute); err != nil {
		t.Fatalf("could not set custom duration: %s", err)
	}

	if windowStillClosedAfter(t, 1, custom, 1200*time.Millisecond) {
		t.Fatalf("the global limit must refill after one second")
	}
}
