package runner_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// In DNS mode, results under the queried TLD must be kept whatever their case.
func TestEnumerateDNSModeSuffixIsCaseInsensitive(t *testing.T) { //nolint:paralleltest // shared source registry
	agent.AllSources["fakesrc"] = &fakeSource{values: []string{"API.GOOGLE", "Mail.Google", "docs.google", "other.example"}}
	defer delete(agent.AllSources, "fakesrc")

	options := &runner.Options{
		Sources:            []string{"fakesrc"},
		DiscoveryMode:      source.DNSMode,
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
	if err := r.EnumerateSingleQuery("google", []io.Writer{&output}); err != nil {
		t.Fatalf("could not enumerate: %s", err)
	}
	got := output.String()
	for _, want := range []string{"api.google", "mail.google", "docs.google"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %s in results, got: %q", want, got)
		}
	}
	if strings.Contains(got, "other.example") {
		t.Errorf("result outside the queried TLD was kept: %q", got)
	}
}
