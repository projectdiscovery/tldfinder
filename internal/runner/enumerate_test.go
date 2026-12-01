package runner_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// fakeSource emits fixed results so enumeration can run without network.
type fakeSource struct{}

func (s *fakeSource) Run(_ context.Context, _ string, _ *session.Session) <-chan source.Result {
	results := make(chan source.Result, 2)
	results <- source.Result{Type: source.Domain, Source: "fakesrc", Value: "foo.github.io"}
	results <- source.Result{Type: source.Domain, Source: "fakesrc", Value: "bar.github.io"}
	close(results)
	return results
}

func (s *fakeSource) Name() string    { return "fakesrc" }
func (s *fakeSource) IsDefault() bool { return false }
func (s *fakeSource) SupportedDiscoveryModes() []source.DiscoveryMode {
	return []source.DiscoveryMode{source.DomainMode}
}
func (s *fakeSource) DiscoveryType() source.DiscoveryType { return source.Passive }
func (s *fakeSource) NeedsKey() bool                      { return false }
func (s *fakeSource) AddApiKeys([]string)                 {}
func (s *fakeSource) Statistics() source.Statistics       { return source.Statistics{} }

// Domains on private (non-ICANN) suffixes like github.io are distinct sites
// and must not collapse into the bare suffix.
func TestEnumeratePrivateSuffixDomainsAreNotCollapsed(t *testing.T) {
	agent.AllSources["fakesrc"] = &fakeSource{}
	defer delete(agent.AllSources, "fakesrc")

	options := &runner.Options{
		Sources:            []string{"fakesrc"},
		DiscoveryMode:      source.DomainMode,
		ProviderConfig:     t.TempDir() + "/provider-config.yaml",
		Timeout:            10,
		MaxEnumerationTime: 1,
		RateLimit:          100,
	}
	r, err := runner.NewRunner(options)
	if err != nil {
		t.Fatalf("could not create runner: %s", err)
	}

	var output bytes.Buffer
	if err := r.EnumerateSingleQuery("example", []io.Writer{&output}); err != nil {
		t.Fatalf("could not enumerate: %s", err)
	}

	if !strings.Contains(output.String(), "foo.github.io") {
		t.Errorf("expected foo.github.io in results, got: %q", output.String())
	}
	if !strings.Contains(output.String(), "bar.github.io") {
		t.Errorf("expected bar.github.io in results, got: %q", output.String())
	}
	if strings.TrimSpace(output.String()) == "github.io" {
		t.Errorf("distinct private-suffix domains collapsed into the bare suffix")
	}
}
