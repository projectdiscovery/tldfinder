//nolint:testpackage // reads the unexported defaultRateLimits
package runner

import (
	"strings"
	"testing"
)

// goflags keeps one limit per key and the last entry silently replaces the
// earlier ones, so a repeated source makes the help text and the generated
// config list a limit that never applies.
func TestDefaultRateLimitsHaveOneEntryPerSource(t *testing.T) {
	t.Parallel()

	seen := make(map[string]string, len(defaultRateLimits))

	for _, entry := range defaultRateLimits {
		source, _, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("default rate limit %q is not in key=value format", entry)
		}

		if previous, dup := seen[source]; dup {
			t.Errorf("source %q has two default rate limits: %q and %q", source, previous, entry)
		}

		seen[source] = entry
	}
}
