package runner_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// fakeSource emits fixed results so enumeration can run without network.
type fakeSource struct {
	values []string
	onRun  func()

	mu      sync.Mutex
	queries []string
}

func (s *fakeSource) Run(_ context.Context, query string, _ *session.Session) <-chan source.Result {
	if s.onRun != nil {
		s.onRun()
	}

	s.mu.Lock()
	s.queries = append(s.queries, query)
	s.mu.Unlock()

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
	return []source.DiscoveryMode{source.DNSMode, source.TLDMode, source.DomainMode}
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

// A target must reach the sources as the same query whether it came from -d
// or from stdin: both feed EnumerateMultipleQueries, so the query is
// normalized once there.
func TestEnumerateMultipleQueriesNormalizesTargets(t *testing.T) { //nolint:paralleltest // shared source registry
	const (
		www = "www.example.com"
		sld = "example"
		tld = "google"
	)

	tests := []struct {
		name  string
		mode  source.DiscoveryMode
		input string
		want  []string
	}{
		{"tld mode extracts the second-level label", source.TLDMode, www, []string{sld}},
		{"tld mode keeps a bare label", source.TLDMode, sld, []string{sld}},
		{"dns mode extracts the private TLD", source.DNSMode, "foo.example.google", []string{tld}},
		{"dns mode skips a non-private TLD", source.DNSMode, "example.com", nil},
		{"dns mode keeps a bare private TLD", source.DNSMode, tld, []string{tld}},
		{"domain mode leaves the target as typed", source.DomainMode, www, []string{www}},
		{"surrounding quotes and case are removed", source.TLDMode, ` "WWW.Example.com" `, []string{sld}},
	}

	for _, tcase := range tests { //nolint:paralleltest // shared source registry
		t.Run(tcase.name, func(t *testing.T) {
			if got := queriesFor(t, tcase.mode, tcase.input, false); !slices.Equal(got, tcase.want) {
				t.Errorf("stdin-style input %q queried %q, want %q", tcase.input, got, tcase.want)
			}

			if got := queriesFor(t, tcase.mode, tcase.input, true); !slices.Equal(got, tcase.want) {
				t.Errorf("-d input %q queried %q, want %q", tcase.input, got, tcase.want)
			}
		})
	}
}

// queriesFor runs one target through the runner, either as a reader (stdin)
// or as Options.Domain (-d), and returns the queries the sources received.
func queriesFor(t *testing.T, mode source.DiscoveryMode, input string, viaDomain bool) []string {
	t.Helper()

	fake := new(fakeSource)
	agent.AllSources["fakesrc"] = fake

	defer delete(agent.AllSources, "fakesrc")

	options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
		Sources:            []string{"fakesrc"},
		DiscoveryMode:      mode,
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

	if viaDomain {
		options.Domain = []string{input}
		err = enumerator.RunEnumerationWithCtx(t.Context())
	} else {
		err = enumerator.EnumerateMultipleQueries(strings.NewReader(input+"\n"), []io.Writer{io.Discard})
	}

	if err != nil {
		t.Fatalf("could not enumerate: %s", err)
	}

	return fake.queries
}

// A target with path separators or dot segments must not move the output file
// outside OutputDirectory.
func TestEnumerateOutputStaysInsideOutputDirectory(t *testing.T) { //nolint:paralleltest // shared source registry
	tests := []struct {
		name  string
		input string
	}{
		{"parent traversal", "../../notes"},
		{"dot dot", ".."},
		{"dot", "."},
	}

	for _, tcase := range tests {
		t.Run(tcase.name, func(t *testing.T) {
			agent.AllSources["fakesrc"] = new(fakeSource)
			defer delete(agent.AllSources, "fakesrc")

			root := t.TempDir()
			outputDir := filepath.Join(root, "a", "out")
			if err := os.MkdirAll(outputDir, 0o755); err != nil {
				t.Fatalf("could not create output directory: %s", err)
			}

			options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
				Sources:            []string{"fakesrc"},
				DiscoveryMode:      source.DomainMode,
				ProviderConfig:     t.TempDir() + "/provider-config.yaml",
				Timeout:            10,
				MaxEnumerationTime: 1,
				RateLimit:          100,
				Output:             io.Discard,
				OutputDirectory:    outputDir,
				NoColor:            true,
			}

			enumerator, err := runner.NewRunner(options)
			if err != nil {
				t.Fatalf("could not create runner: %s", err)
			}

			if err := enumerator.EnumerateMultipleQueries(strings.NewReader(tcase.input+"\n"), []io.Writer{io.Discard}); err != nil {
				t.Fatalf("could not enumerate: %s", err)
			}

			escaped := filepath.Join(outputDir, tcase.input) + ".txt"
			if _, err := os.Stat(escaped); !os.IsNotExist(err) {
				t.Errorf("target %q wrote outside the output directory at %s", tcase.input, escaped)
			}

			entries, err := os.ReadDir(outputDir)
			if err != nil {
				t.Fatalf("could not read output directory: %s", err)
			}
			if len(entries) != 1 || entries[0].IsDir() {
				t.Errorf("expected one output file inside %s, got %v", outputDir, entries)
			}
		})
	}
}

// Cancelling the context during the first target must stop the remaining ones.
func TestEnumerateMultipleQueriesStopsOnCancelledContext(t *testing.T) { //nolint:paralleltest // shared source registry
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &fakeSource{onRun: cancel}
	agent.AllSources["fakesrc"] = fake
	defer delete(agent.AllSources, "fakesrc")

	outputDir := t.TempDir()
	options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
		Sources:            []string{"fakesrc"},
		DiscoveryMode:      source.DomainMode,
		ProviderConfig:     t.TempDir() + "/provider-config.yaml",
		Timeout:            10,
		MaxEnumerationTime: 1,
		RateLimit:          100,
		Output:             io.Discard,
		OutputDirectory:    outputDir,
		NoColor:            true,
	}

	enumerator, err := runner.NewRunner(options)
	if err != nil {
		t.Fatalf("could not create runner: %s", err)
	}

	if err := enumerator.EnumerateMultipleQueriesWithCtx(ctx, strings.NewReader("first.example\nsecond.example\n"), []io.Writer{io.Discard}); err != nil {
		t.Fatalf("could not enumerate: %s", err)
	}

	if got := len(fake.queries); got != 1 {
		t.Errorf("expected 1 query after cancellation, got %d (%q)", got, fake.queries)
	}

	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatalf("could not read output directory: %s", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected 1 output file after cancellation, got %d", len(entries))
	}
}
