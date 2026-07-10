//go:build darwin

package main

import "testing"

func TestParseLaunchdActiveCount(t *testing.T) {
	t.Parallel()
	sample := `
system/arxont-agent = {
	active count = 1
	path = /Library/LaunchDaemons/arxont-agent.plist
}
`
	n, err := parseLaunchdActiveCount(sample)
	if err != nil {
		t.Fatalf("parseLaunchdActiveCount: %v", err)
	}
	if n != 1 {
		t.Fatalf("active count=%d want 1", n)
	}
}

func TestParseLaunchdActiveCount_zero(t *testing.T) {
	t.Parallel()
	n, err := parseLaunchdActiveCount("active count = 0\n")
	if err != nil {
		t.Fatalf("parseLaunchdActiveCount: %v", err)
	}
	if n != 0 {
		t.Fatalf("active count=%d want 0", n)
	}
}

func TestParseLaunchdActiveCount_missing(t *testing.T) {
	t.Parallel()
	if _, err := parseLaunchdActiveCount("no metrics here"); err == nil {
		t.Fatal("expected error when active count missing")
	}
}
