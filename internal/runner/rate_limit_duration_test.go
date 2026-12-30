package runner_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// probeSource runs check against the session's rate limiter for "probe".
type probeSource struct {
	check func(sess *session.Session)
}

func (s *probeSource) Run(_ context.Context, _ string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	go func() {
		defer close(results)
		s.check(sess)
	}()
	return results
}

func (s *probeSource) Name() string    { return "probe" }
func (s *probeSource) IsDefault() bool { return false }
func (s *probeSource) SupportedDiscoveryModes() []source.DiscoveryMode {
	return []source.DiscoveryMode{source.DNSMode, source.TLDMode, source.DomainMode}
}
func (s *probeSource) DiscoveryType() source.DiscoveryType { return source.Passive }
func (s *probeSource) NeedsKey() bool                      { return false }
func (s *probeSource) AddApiKeys([]string)                 {}
func (s *probeSource) Statistics() source.Statistics       { return source.Statistics{} }

// runProbe enumerates with only the probe source, the given -rl and -rls
// values, and runs check inside the source.
func runProbe(t *testing.T, globalRateLimit int, rateLimits []string, check func(sess *session.Session)) {
	t.Helper()
	agent.AllSources["probe"] = &probeSource{check: check}
	defer delete(agent.AllSources, "probe")

	options := &runner.Options{
		Sources:            []string{"probe"},
		DiscoveryMode:      source.DNSMode,
		ProviderConfig:     t.TempDir() + "/provider-config.yaml",
		Timeout:            10,
		MaxEnumerationTime: 1,
		RateLimit:          globalRateLimit,
	}
	for _, rl := range rateLimits {
		if err := options.RateLimits.Set(rl); err != nil {
			t.Fatalf("could not parse rate limit %q: %s", rl, err)
		}
	}
	r, err := runner.NewRunner(options)
	if err != nil {
		t.Fatalf("could not create runner: %s", err)
	}
	if err := r.EnumerateSingleQuery("google", []io.Writer{io.Discard}); err != nil {
		t.Fatalf("could not enumerate: %s", err)
	}
}

// tokenBackAfter takes the first token for probe and reports whether a
// limit of 1 has a token again after wait.
func tokenBackAfter(t *testing.T, globalRateLimit int, rateLimits []string, wait time.Duration) bool {
	t.Helper()
	var back bool
	runProbe(t, globalRateLimit, rateLimits, func(sess *session.Session) {
		if limit, err := sess.MultiRateLimiter.GetLimit("probe"); err != nil || limit != 1 {
			t.Errorf("want a limit of 1 for probe, got %d (err %v)", limit, err)
			return
		}
		if err := sess.MultiRateLimiter.Take("probe"); err != nil {
			t.Errorf("could not take the first token: %s", err)
			return
		}
		time.Sleep(wait)
		back = sess.MultiRateLimiter.CanTake("probe")
	})
	return back
}

// -rls probe=1/3s must wait three seconds between requests, not one.
func TestPerSourceRateLimitDuration(t *testing.T) { //nolint:paralleltest // shared source registry
	var secondWithin2s bool
	runProbe(t, 100, []string{"probe=1/3s"}, func(sess *session.Session) {
		if err := sess.MultiRateLimiter.Take("probe"); err != nil {
			t.Errorf("could not take the first token: %s", err)
			return
		}
		done := make(chan struct{})
		go func() {
			_ = sess.MultiRateLimiter.Take("probe")
			close(done)
		}()
		select {
		case <-done:
			secondWithin2s = true
		case <-time.After(2 * time.Second):
		}
	})
	if secondWithin2s {
		t.Fatalf("with probe=1/3s the second token came back within 2s: the duration was ignored")
	}
}

// -rls probe=1/m, like the default waybackarchive=15/m, is per minute.
func TestPerSourceRateLimitPerMinute(t *testing.T) { //nolint:paralleltest // shared source registry
	if tokenBackAfter(t, 100, []string{"probe=1/m"}, 1200*time.Millisecond) {
		t.Fatalf("with probe=1/m a token came back after about a second: the window is not one minute")
	}
}

// -rls probe=1/s stays per second.
func TestPerSourceRateLimitPerSecond(t *testing.T) { //nolint:paralleltest // shared source registry
	if !tokenBackAfter(t, 100, []string{"probe=1/s"}, 1200*time.Millisecond) {
		t.Fatalf("with probe=1/s no token came back after more than a second")
	}
}

// A source without its own limit uses the global -rl, per second, even when
// other sources have a per-minute limit.
func TestGlobalRateLimitStaysPerSecond(t *testing.T) { //nolint:paralleltest // shared source registry
	if !tokenBackAfter(t, 1, []string{"other=1/m"}, 1200*time.Millisecond) {
		t.Fatalf("with -rl 1 no token came back after more than a second")
	}
}

// A per-source count of zero falls back to the global -rl, per second, and
// ignores the per-source duration.
func TestZeroPerSourceRateLimitUsesGlobalPerSecond(t *testing.T) { //nolint:paralleltest // shared source registry
	if !tokenBackAfter(t, 1, []string{"probe=0/m"}, 1200*time.Millisecond) {
		t.Fatalf("with probe=0/m and -rl 1 no token came back after more than a second")
	}
}
