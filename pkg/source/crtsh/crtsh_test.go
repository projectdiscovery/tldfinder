package crtsh

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExtractorQuotesQuery(t *testing.T) {
	re := newExtractor("example.com")
	if got := re.FindAllString("a.example.com", -1); len(got) != 1 || got[0] != "a.example.com" {
		t.Fatalf("expected a.example.com, got %v", got)
	}
	if got := re.FindAllString("a.exampleXcom", -1); len(got) != 0 {
		t.Fatalf("a dot in the query must only match a dot, got %v", got)
	}
}

func TestExtractorSpecialCharactersDoNotPanic(t *testing.T) {
	for _, q := range []string{"a+b.com", "foo(bar.com", "x[y.com"} {
		_ = newExtractor(q)
	}
}

func TestHTTPFallbackLowercasesAndCountsResults(t *testing.T) {
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key: "crtsh", IsUnlimited: true, MaxCount: ^uint(0), Duration: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess := &session.Session{
		MultiRateLimiter: mrl,
		Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			body := `[{"id":1,"name_value":"WWW.Example.com\nmail.example.com"}]`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		})},
	}
	s := &Source{}
	results := make(chan source.Result, 10)
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, s.Name())
	if !s.getSubdomainsFromHTTP(ctx, "example.com", newExtractor("example.com"), sess, results) {
		t.Fatal("expected success")
	}
	close(results)
	var got []string
	for r := range results {
		got = append(got, r.Value)
	}
	if len(got) != 2 || got[0] != "www.example.com" || got[1] != "mail.example.com" {
		t.Fatalf("expected lowercased names, got %v", got)
	}
	if s.results != 2 {
		t.Fatalf("expected 2 results counted, got %d", s.results)
	}
}
