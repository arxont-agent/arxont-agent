package main

import "testing"

func TestUniqueSortedProcessNames_excludesKernelThreads(t *testing.T) {
	t.Parallel()
	input := []ProcessTelemetry{
		{Name: "kworker/0:0-cgwb_release"},
		{Name: "nginx"},
		{Name: "php8.3"},
		{Name: "grep"},
	}
	got := uniqueSortedProcessNames(input)
	want := []string{"grep", "nginx", "php8.3"}
	if len(got) != len(want) {
		t.Fatalf("len=%d want=%d got=%v", len(got), len(want), got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("orden incorrecto en idx %d: got=%v want=%v", i, got, want)
		}
	}
}
