package runner_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// perTargetSource fails only for the target it was told to fail, and records
// every query it was asked for.
type perTargetSource struct {
	failOn string
	errs   int // error events emitted for failOn

	mu      sync.Mutex
	queries []string
}

func (s *perTargetSource) Run(_ context.Context, query string, _ *session.Session) <-chan source.Result {
	s.mu.Lock()
	s.queries = append(s.queries, query)
	s.mu.Unlock()

	results := make(chan source.Result, 2)
	if query == s.failOn {
		for i := 0; i < s.errs; i++ {
			results <- source.Result{Source: "failing", Type: source.Error, Error: errors.New("endpoint down")}
		}
	} else {
		results <- source.Result{Source: "failing", Type: source.Domain, Value: query}
	}
	close(results)
	return results
}

func (s *perTargetSource) Name() string    { return "failing" }
func (s *perTargetSource) IsDefault() bool { return false }
func (s *perTargetSource) SupportedDiscoveryModes() []source.DiscoveryMode {
	return []source.DiscoveryMode{source.DNSMode, source.TLDMode, source.DomainMode}
}
func (s *perTargetSource) DiscoveryType() source.DiscoveryType { return source.Passive }
func (s *perTargetSource) NeedsKey() bool                      { return false }
func (s *perTargetSource) AddApiKeys([]string)                 {}
func (s *perTargetSource) Statistics() source.Statistics       { return source.Statistics{} }

func newFailingRunner(t *testing.T, failing *perTargetSource) *runner.Runner {
	t.Helper()

	agent.AllSources["failing"] = failing

	options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
		Sources:            []string{"failing"},
		DiscoveryMode:      source.DomainMode,
		ProviderConfig:     t.TempDir() + "/provider-config.yaml",
		Timeout:            10,
		MaxEnumerationTime: 1,
		RateLimit:          100,
		Output:             io.Discard,
		NoColor:            true,
	}

	enumerator, err := runner.NewRunner(options)
	if err != nil {
		t.Fatalf("could not create runner: %s", err)
	}
	return enumerator
}

// One target whose sources fail must not cancel the targets after it: the run
// reports the failure at the end and still enumerates the rest of the list.
func TestEnumerateMultipleQueriesKeepsGoingAfterATargetFails(t *testing.T) { //nolint:paralleltest // shared source registry
	failing := &perTargetSource{failOn: "b.example", errs: 1}

	defer delete(agent.AllSources, "failing")

	enumerator := newFailingRunner(t, failing)
	err := enumerator.EnumerateMultipleQueries(strings.NewReader("a.example\nb.example\nc.example\n"), []io.Writer{io.Discard})
	if err == nil {
		t.Fatalf("a target whose sources failed returned no error")
	}
	if !strings.Contains(err.Error(), "1 of 3 target(s) failed") {
		t.Fatalf("the error does not say how much of the list failed: %s", err)
	}
	want := []string{"a.example", "b.example", "c.example"}
	if strings.Join(failing.queries, ",") != strings.Join(want, ",") {
		t.Fatalf("targets after the failing one were dropped: got %q, want %q", failing.queries, want)
	}
}

// One source that failed twice is one failed source, not two.
func TestNoResultsErrorCountsDistinctSources(t *testing.T) { //nolint:paralleltest // shared source registry
	failing := &perTargetSource{failOn: "a.example", errs: 2}

	defer delete(agent.AllSources, "failing")

	enumerator := newFailingRunner(t, failing)
	err := enumerator.EnumerateMultipleQueries(strings.NewReader("a.example\n"), []io.Writer{io.Discard})
	if err == nil {
		t.Fatalf("a target whose only source failed returned no error")
	}
	if !strings.Contains(err.Error(), "1 source(s) failed") {
		t.Fatalf("two error events from one source were counted as two sources: %s", err)
	}
}
