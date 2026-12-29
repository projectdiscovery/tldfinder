package runner

import (
	"testing"

	"golang.org/x/net/publicsuffix"

	"github.com/projectdiscovery/tldfinder/pkg/registry"
)

// A name under a TLD the public suffix list knows stays as discovered, and a
// shared private suffix keeps its registrable name.
func TestNormalizeDiscoveredDomain(t *testing.T) {
	for _, tc := range []struct{ in, query, want string }{
		{"jobs.intel", "intel", "jobs.intel"},
		{"www.example.com", "example.com", "www.example.com"},
		{"foo.github.io", "github.io", "foo.github.io"},
		{"bar.foo.github.io", "github.io", "foo.github.io"},
		{"intel", "intel", "intel"},
		{"*.intel", "intel", "intel"},
		{"*.jobs.intel", "intel", "jobs.intel"},
		{"MiXeD.Example.COM", "example.com", "mixed.example.com"},
		// Domain mode accepts a trailing dot on the query and passes it through
		// unchanged, so the comparison has to see the same TLD the suffix does.
		{"jobs.intel", "intel.", "jobs.intel"},
		{"jobs.intel", ".intel", "jobs.intel"},
		// TLD mode: the query is a label and the name is <label>.<unlisted tld>.
		{"example.bentley", "example", "example.bentley"},
		{"foo.example.bentley", "example", "bentley"},
	} {
		if got := normalizeDiscoveredDomain(tc.in, tc.query); got != tc.want {
			t.Errorf("normalizeDiscoveredDomain(%q, %q) = %q, want %q", tc.in, tc.query, got, tc.want)
		}
	}
}

// The private TLDs this tool accepts but the public suffix list does not resolve
// must not collapse every discovered name under them to the bare TLD.
func TestNormalizeDiscoveredDomainKeepsNamesUnderUnknownTLDs(t *testing.T) {
	var unresolved []string
	for _, tld := range registry.PrivateTLDs {
		if suffix, icann := publicsuffix.PublicSuffix("example." + tld); suffix != tld || !icann {
			unresolved = append(unresolved, tld)
		}
	}
	if len(unresolved) == 0 {
		t.Fatal("the list no longer has TLDs the publicsuffix data does not resolve")
	}

	for _, tld := range unresolved {
		for _, name := range []string{"jobs." + tld, "www." + tld, "a.b." + tld} {
			if got := normalizeDiscoveredDomain(name, tld); got != name {
				t.Errorf("normalizeDiscoveredDomain(%q, %q) = %q, want %q (must not collapse to the query)", name, tld, got, name)
			}
		}
		if got := normalizeDiscoveredDomain(tld, tld); got != tld {
			t.Errorf("normalizeDiscoveredDomain(%q, %q) = %q, want the bare TLD unchanged", tld, tld, got)
		}
	}
	t.Logf("%d of %d private TLDs are not resolved by the publicsuffix list", len(unresolved), len(registry.PrivateTLDs))
}
