//go:build !lite

package analytics

import (
	"os"
	"testing"
	"time"
)

func writeGarbage(path string) error {
	os.Remove(path + ".wal")
	return os.WriteFile(path, []byte("this is not a duckdb file, not even close........................"), 0o600)
}

func TestBucketFor(t *testing.T) {
	for span, want := range map[time.Duration]time.Duration{
		15 * time.Minute:    5 * time.Second,
		time.Hour:           30 * time.Second,
		6 * time.Hour:       5 * time.Minute,
		24 * time.Hour:      5 * time.Minute,
		72 * time.Hour:      30 * time.Minute,
		90 * 24 * time.Hour: 12 * time.Hour,
	} {
		if got := BucketFor(span); got != want {
			t.Errorf("BucketFor(%v) = %v, want %v", span, got, want)
		}
	}
}
