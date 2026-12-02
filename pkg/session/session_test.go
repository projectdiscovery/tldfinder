package session

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/ratelimit"
)

func newTestSession(t *testing.T) *Session {
	t.Helper()
	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key: "test", IsUnlimited: true, MaxCount: ^uint(0), Duration: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Session{Client: &http.Client{}, MultiRateLimiter: mrl}
}

func TestFailedResponseKeepsBodyWithDebugLogging(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"invalid key"}`))
	}))
	defer srv.Close()

	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	defer gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)

	sess := newTestSession(t)
	ctx := context.WithValue(context.Background(), CtxSourceArg, "test")
	resp, err := sess.SimpleGet(ctx, srv.URL)
	if err == nil {
		t.Fatal("expected an error for a 403 response")
	}
	if resp == nil {
		t.Fatal("expected the response to be returned together with the error")
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != `{"error":"invalid key"}` {
		t.Fatalf("response body was lost after debug logging, got %q", body)
	}
}

type errBody struct{ closed bool }

func (b *errBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (b *errBody) Close() error             { b.closed = true; return nil }

func TestDiscardHTTPResponseClosesBodyOnReadError(t *testing.T) {
	body := &errBody{}
	(&Session{}).DiscardHTTPResponse(&http.Response{Body: body})
	if !body.closed {
		t.Fatal("body must be closed even when draining it fails")
	}
}
