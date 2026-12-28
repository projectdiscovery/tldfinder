package crtsh

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/tldfinder/pkg/session"
)

// The SQL endpoint is a direct TCP connection to crt.sh:5432 that no proxy can
// carry, so it needs a connect timeout of its own: without one a filtered port
// stalls the run until the enumeration deadline.
func TestPostgresDSNHasAConnectTimeout(t *testing.T) {
	if dsn := postgresDSN(7); !strings.Contains(dsn, "connect_timeout=7") {
		t.Fatalf("the DSN carries no connect timeout: %q", dsn)
	}
	if dsn := postgresDSN(0); !strings.Contains(dsn, "connect_timeout=10") {
		t.Fatalf("a missing timeout does not fall back to the default: %q", dsn)
	}
}

// A proxy the user asked for is the only route out, so the source must not open
// the SQL connection around it.
func TestSQLPathIsSkippedWhenAProxyIsConfigured(t *testing.T) {
	if usesSQLEndpoint(&session.Session{Proxy: "http://127.0.0.1:1"}) {
		t.Fatal("the SQL endpoint is used even though a proxy is configured")
	}
	if !usesSQLEndpoint(&session.Session{Proxy: "   "}) {
		t.Fatal("a blank proxy must not disable the SQL endpoint")
	}
	if !usesSQLEndpoint(&session.Session{}) {
		t.Fatal("the SQL endpoint must stay the first route when no proxy is configured")
	}
}
