//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSharingViolationRetry(t *testing.T) {
	t.Parallel()
	if !isWindowsSharingViolation(windows.Errno(windows.ERROR_SHARING_VIOLATION)) {
		t.Fatal("expected ERROR_SHARING_VIOLATION to classify as sharing violation")
	}
}
