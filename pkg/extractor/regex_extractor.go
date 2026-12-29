package extractor

import (
	"regexp"
	"strings"
)

// RegexDomainExtractor is a concrete implementation of the DomainExtractor interface, using regex for extraction.
type RegexDomainExtractor struct {
	extractor *regexp.Regexp
}

// NewRegexDomainExtractor creates a new regular expression to extract domains
func NewRegexDomainExtractor() (*RegexDomainExtractor, error) {
	// a TLD is either letters, or a punycode label, which holds digits and
	// hyphens: without that arm the pattern stops at the first two letters of
	// "xn--fiqs8s" and reports the rest of the label as a domain of its own.
	// The label is followed by a character that cannot be part of a domain, so
	// a pattern that only took part of a label is not reported as a match.
	extractor, err := regexp.Compile(`(?m)\b((?:[a-zA-Z0-9-]+\.)+(?:xn--[a-zA-Z0-9-]*[a-zA-Z0-9]|[a-zA-Z]{2,}))(?:[^a-zA-Z0-9-]|$)`)
	if err != nil {
		return nil, err
	}
	return &RegexDomainExtractor{extractor: extractor}, nil
}

// Extract implements the DomainExtractor interface, using the regex to find domains in the given text.
func (re *RegexDomainExtractor) Extract(text string) []string {
	matches := re.extractor.FindAllStringSubmatch(text, -1)
	var domains []string
	for _, match := range matches {
		// the whole match includes the character that ends the domain
		domains = append(domains, strings.ToLower(match[1]))
	}
	return domains
}
