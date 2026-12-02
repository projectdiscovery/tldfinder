package bufferover

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/tldfinder/pkg/extractor"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestSession(t *testing.T, status int, body string) *session.Session {
	t.Helper()
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key: "bufferover", IsUnlimited: true, MaxCount: ^uint(0), Duration: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := extractor.NewRegexDomainExtractor()
	if err != nil {
		t.Fatal(err)
	}
	return &session.Session{
		Extractor:        ext,
		MultiRateLimiter: mrl,
		Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Status:     http.StatusText(status),
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     http.Header{},
			}, nil
		})},
	}
}

func run(t *testing.T, sess *session.Session) (domains []string, errs []error) {
	t.Helper()
	s := &Source{}
	s.AddApiKeys([]string{"key"})
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, s.Name())
	for r := range s.Run(ctx, "example.com", sess) {
		switch r.Type {
		case source.Domain:
			domains = append(domains, r.Value)
		case source.Error:
			errs = append(errs, r.Error)
		}
	}
	return
}

func TestRejectedRequestIsReportedAsError(t *testing.T) {
	// a rejected request must be an error even when the body is valid json
	sess := newTestSession(t, http.StatusTooManyRequests, `{"Meta":{"Errors":[]},"Results":["1.1.1.1,x,a.example.com"]}`)
	domains, errs := run(t, sess)
	if len(domains) != 0 {
		t.Fatalf("expected no domains from a rejected request, got %v", domains)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "429") {
		t.Fatalf("expected one 429 error, got %v", errs)
	}
}

func TestSuccessfulResponse(t *testing.T) {
	sess := newTestSession(t, http.StatusOK, `{"Meta":{"Errors":[]},"Results":["1.1.1.1,x,a.example.com"]}`)
	domains, errs := run(t, sess)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(domains) != 1 || domains[0] != "a.example.com" {
		t.Fatalf("expected a.example.com, got %v", domains)
	}
}
