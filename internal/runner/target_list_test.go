package runner_test

import (
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/tldfinder/internal/runner"
	"github.com/projectdiscovery/tldfinder/pkg/agent"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

// A target list is read with a bufio.Scanner, whose default token limit is 64
// KiB. A longer line - a JSON file passed by mistake, a corrupted export - ended
// the read without a word: the targets after it were never enumerated and the
// run exited successfully, so the output looked complete.
func TestEnumerateMultipleQueriesReportsAnUnreadableTargetList(t *testing.T) { //nolint:paralleltest // shared source registry
	fake := new(fakeSource)
	agent.AllSources["fakesrc"] = fake

	defer delete(agent.AllSources, "fakesrc")

	options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
		Sources:            []string{"fakesrc"},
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

	// Past the raised limit, so the read itself fails: the run must say so
	// rather than report the part of the list that fit.
	input := "first.example\n" + strings.Repeat("x", 2<<20) + "\nlast.example\n"
	err = enumerator.EnumerateMultipleQueries(strings.NewReader(input), []io.Writer{io.Discard})
	if err == nil {
		t.Fatalf("a target list that stopped mid-read returned no error; %d targets were enumerated", len(fake.queries))
	}
	if !strings.Contains(err.Error(), "target list") {
		t.Fatalf("the error does not name the target list: %s", err)
	}
}

// A line long enough to trip the default scanner but short enough to be a
// target file is still read: the limit is raised rather than only reported.
func TestEnumerateMultipleQueriesReadsALongTargetLine(t *testing.T) { //nolint:paralleltest // shared source registry
	fake := new(fakeSource)
	agent.AllSources["fakesrc"] = fake

	defer delete(agent.AllSources, "fakesrc")

	options := &runner.Options{ //nolint:exhaustruct,exhaustruct_v5 // only the fields the enumeration reads
		Sources:            []string{"fakesrc"},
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

	// 70 KiB of label characters is not a domain anyone has, but it is under the
	// raised limit and must not silently end the read.
	long := strings.Repeat("a", 70*1024) + ".example"
	if err := enumerator.EnumerateMultipleQueries(strings.NewReader(long+"\n"), []io.Writer{io.Discard}); err != nil {
		t.Fatalf("a long target line was reported as a read failure: %s", err)
	}
	if len(fake.queries) != 1 {
		t.Fatalf("the long target was not enumerated: %q", fake.queries)
	}
}
