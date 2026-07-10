//go:build !integration

package main

import "testing"

func TestBufferSizeLimit(t *testing.T) {
	// Sin t.Parallel: muta bufferMaxKeysTestOverride.
	runTestBufferSizeLimit(t, testBufferMaxKeys)
}
