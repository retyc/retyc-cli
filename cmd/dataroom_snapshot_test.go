package cmd

import (
	"testing"
	"time"
)

func TestParseSnapshotExpires(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"": 0, "0": 0, "30d": 30 * 24 * time.Hour, "\t2d\n": 48 * time.Hour, "720h": 720 * time.Hour, "1d": 24 * time.Hour,
	} {
		got, err := parseSnapshotExpires(raw)
		if err != nil || got != want {
			t.Errorf("parseSnapshotExpires(%q) = %s, %v; want %s", raw, got, err, want)
		}
	}
	for _, raw := range []string{"d", "-3d", "1.5d", "30 days", "1y"} {
		if _, err := parseSnapshotExpires(raw); err == nil {
			t.Errorf("parseSnapshotExpires(%q) accepted", raw)
		}
	}
}
