package registry

import (
	"slices"
	"testing"
)

func TestProcessTLDDataTrimsCarriageReturns(t *testing.T) {
	t.Parallel()

	got := processTLDData("google\r\ncom")
	want := []string{"google", "com"}
	if !slices.Equal(got, want) {
		t.Errorf("processTLDData returned %q, want %q", got, want)
	}
}
