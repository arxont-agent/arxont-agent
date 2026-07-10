package main

import (
	"testing"
)

func TestPerformCloneRecover_dryRun(t *testing.T) {
	res := performCloneRecover(true)
	if res.Error != "" {
		t.Fatalf("dry-run error: %s", res.Error)
	}
	if len(res.Steps) < 4 {
		t.Fatalf("expected >=4 steps, got %d", len(res.Steps))
	}
}
