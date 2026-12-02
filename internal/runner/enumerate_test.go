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
type fakeSource struct {
	values []string
}

func (s *fakeSource) Run(_ context.Context, _ string, _ *session.Session) <-chan source.Result {
	results := make(chan source.Result, len(s.values))
	for _, value := range s.values {
		results <- source.Result{Type: source.Domain, Source: "fakesrc", Value: value}
	}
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
	output := enumerateFake(t, "foo.github.io", "bar.github.io")

	if !strings.Contains(output, "foo.github.io") {
		t.Errorf("expected foo.github.io in results, got: %q", output)
	}
	if !strings.Contains(output, "bar.github.io") {
		t.Errorf("expected bar.github.io in results, got: %q", output)
	}
	if strings.TrimSpace(output) == "github.io" {
		t.Errorf("distinct private-suffix domains collapsed into the bare suffix")
	}
}

// Domains whose suffix is not on the public suffix list are still
// deduplicated to the suffix.
func TestEnumerateUnlistedSuffixDomainsAreCollapsed(t *testing.T) {
	output := enumerateFake(t, "foo.example.notarealtld", "bar.example.notarealtld")

	if got := strings.TrimSpace(output); got != "notarealtld" {
		t.Errorf("expected unlisted-suffix domains to collapse into notarealtld, got: %q", got)
	}
}

func enumerateFake(t *testing.T, values ...string) string {
	t.Helper()
	agent.AllSources["fakesrc"] = &fakeSource{values: values}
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
	return output.String()
}
