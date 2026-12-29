package crtsh

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
)

func testSession(t *testing.T, transport http.RoundTripper) *session.Session {
	t.Helper()

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key: "crtsh", IsUnlimited: true, MaxCount: ^uint(0), Duration: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &session.Session{
		MultiRateLimiter: mrl,
		Client:           &http.Client{Transport: transport},
	}
}

func failingSQL(t *testing.T) {
	t.Helper()

	previous := openDatabase
	openDatabase = func(string) (*sql.DB, error) { return nil, errors.New("dial tcp: connection refused") }
	t.Cleanup(func() { openDatabase = previous })
}

// The SQL endpoint failing is not the source failing: the HTTPS endpoint answers
// the same question. An empty answer from it is a valid empty answer, and
// reporting the SQL error anyway failed a query that had in fact been served.
func TestRecoveredSQLFailureIsNotReported(t *testing.T) {
	failingSQL(t)

	sess := testSession(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[]")), Header: http.Header{}}, nil
	}))

	s := &Source{}
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, s.Name())
	var reportedErrors int
	for result := range s.Run(ctx, "example.com", sess) {
		if result.Type == source.Error {
			reportedErrors++
		}
	}
	if reportedErrors != 0 {
		t.Fatalf("a recovered SQL failure was reported as %d source error(s)", reportedErrors)
	}
	if s.errors != 0 {
		t.Fatalf("the source counted %d failure(s) for a query it answered", s.errors)
	}
}

// When the fallback fails too, the SQL failure is still reported: recovering it
// must not swallow a query that genuinely could not be answered.
func TestSQLFailureIsReportedWhenTheFallbackFailsToo(t *testing.T) {
	failingSQL(t)

	sess := testSession(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no route to host")
	}))

	s := &Source{}
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, s.Name())
	var reportedErrors int
	for result := range s.Run(ctx, "example.com", sess) {
		if result.Type == source.Error {
			reportedErrors++
		}
	}
	if reportedErrors == 0 {
		t.Fatalf("a query that failed on both endpoints reported no error")
	}
}
