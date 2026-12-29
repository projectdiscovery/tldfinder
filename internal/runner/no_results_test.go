package runner

import (
	"errors"
	"testing"
)

// A query that found nothing because its sources failed is not a query that found
// nothing: the caller has to be able to tell the two apart, and the cause has to
// stay reachable.
func TestNoResultsErrorReportsFailedSources(t *testing.T) {
	cause := errors.New("connection refused")
	err := noResultsError("google", 0, map[string][]error{"shodan": {cause}})
	if err == nil {
		t.Fatal("a query that found nothing while a source failed is not an error")
	}
	if !errors.Is(err, cause) {
		t.Fatalf("the cause is not reachable: %v", err)
	}
}

// An empty answer with every source answering is an answer, not a failure.
func TestNoResultsErrorKeepsAnEmptyAnswerSuccessful(t *testing.T) {
	if err := noResultsError("google", 0, nil); err != nil {
		t.Fatalf("an empty answer was reported as an error: %v", err)
	}
}

// Domains found while another source failed is still a successful query: the
// failure is logged per source.
func TestNoResultsErrorKeepsAPartialAnswerSuccessful(t *testing.T) {
	if err := noResultsError("google", 3, map[string][]error{"shodan": {errors.New("timeout")}}); err != nil {
		t.Fatalf("a query that found domains was reported as an error: %v", err)
	}
}
