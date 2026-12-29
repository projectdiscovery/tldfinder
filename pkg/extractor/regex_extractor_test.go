package extractor

import (
	"reflect"
	"testing"
)

// A TLD can be a punycode label, and that is the usual form in a certificate or
// a DNS answer: it is longer than two letters and holds digits and hyphens,
// which a letter-only TLD pattern cannot take. The pattern used to stop at the
// first two letters of it and report the rest of the label as a domain of its
// own, so "example.xn--fiqs8s" came out as "example.xn".
func TestPunycodeTLDIsExtractedWhole(t *testing.T) {
	extractor, err := NewRegexDomainExtractor()
	if err != nil {
		t.Fatalf("could not build the extractor: %v", err)
	}

	cases := map[string][]string{
		"example.xn--fiqs8s":               {"example.xn--fiqs8s"},
		"example.xn--p1ai and example.com": {"example.xn--p1ai", "example.com"},
		"a.example.xn--p1ai":               {"a.example.xn--p1ai"},
		"sub.example.co.uk":                {"sub.example.co.uk"},
		"example.com":                      {"example.com"},
		"no domain here":                   nil,
	}
	for input, want := range cases {
		if got := extractor.Extract(input); !reflect.DeepEqual(got, want) {
			t.Errorf("Extract(%q) = %v, want %v", input, got, want)
		}
	}
}
