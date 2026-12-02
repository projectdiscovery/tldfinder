package agent

import (
	"context"
	"testing"

	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

type fakeSource struct{ name string }

func (f *fakeSource) Run(context.Context, string, *session.Session) <-chan source.Result {
	ch := make(chan source.Result)
	close(ch)
	return ch
}

func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) IsDefault() bool {
	return true
}
func (f *fakeSource) SupportedDiscoveryModes() []source.DiscoveryMode {
	return []source.DiscoveryMode{source.DomainMode}
}
func (f *fakeSource) DiscoveryType() source.DiscoveryType { return source.Passive }
func (f *fakeSource) NeedsKey() bool                      { return false }
func (f *fakeSource) AddApiKeys([]string)                 {}
func (f *fakeSource) Statistics() source.Statistics       { return source.Statistics{} }

func newTestCustomRateLimit() *CustomRateLimit {
	return &CustomRateLimit{
		Custom: mapsutil.SyncLockMap[string, uint]{
			Map: make(map[string]uint),
		},
	}
}

// The global rate limit must apply to every source that has no per-source
// override. Previously such sources were registered as unlimited.
func TestBuildMultiRateLimiterAppliesGlobalRateLimit(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "example"}}}

	mrl, err := a.buildMultiRateLimiter(context.Background(), 100, newTestCustomRateLimit())
	if err != nil {
		t.Fatalf("could not build multi rate limiter: %s", err)
	}
	defer mrl.Stop()

	limit, err := mrl.GetLimit("example")
	if err != nil {
		t.Fatalf("could not get limit: %s", err)
	}
	if limit != 100 {
		t.Fatalf("global rate limit must apply when there is no per-source override: got %d, want 100", limit)
	}
}

// A positive per-source override wins over the global limit.
func TestBuildMultiRateLimiterCustomOverridesGlobal(t *testing.T) {
	custom := newTestCustomRateLimit()
	if err := custom.Custom.Set("example", 5); err != nil {
		t.Fatalf("could not set custom limit: %s", err)
	}

	a := &Agent{sources: []source.Source{&fakeSource{name: "example"}}}

	mrl, err := a.buildMultiRateLimiter(context.Background(), 100, custom)
	if err != nil {
		t.Fatalf("could not build multi rate limiter: %s", err)
	}
	defer mrl.Stop()

	limit, err := mrl.GetLimit("example")
	if err != nil {
		t.Fatalf("could not get limit: %s", err)
	}
	if limit != 5 {
		t.Fatalf("per-source override must win over the global limit: got %d, want 5", limit)
	}
}

// Library callers may omit WithCustomRateLimit entirely; that must not
// panic and must still apply the global limit.
func TestBuildMultiRateLimiterWithoutCustomRateLimit(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "example"}}}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("buildMultiRateLimiter panicked without a custom rate limiter: %v", r)
		}
	}()

	mrl, err := a.buildMultiRateLimiter(context.Background(), 100, nil)
	if err != nil {
		t.Fatalf("could not build multi rate limiter: %s", err)
	}
	defer mrl.Stop()

	limit, err := mrl.GetLimit("example")
	if err != nil {
		t.Fatalf("could not get limit: %s", err)
	}
	if limit != 100 {
		t.Fatalf("global rate limit must apply without a custom rate limiter: got %d, want 100", limit)
	}
}
