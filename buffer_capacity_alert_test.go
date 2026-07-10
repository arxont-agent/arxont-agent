package main

import (
	"fmt"
	"testing"
)

// TestBufferTrimRecordsDataLoss verifica H-010: poda FIFO acumula pérdida para overflow_detected.
func TestBufferTrimRecordsDataLoss(t *testing.T) {
	bufferMaxKeysTestOverride.Store(5)
	t.Cleanup(func() { bufferMaxKeysTestOverride.Store(0) })

	dir := t.TempDir()
	path := dir + "/buf.db"
	buf, err := newLocalBuffer(path, bufferOptions{})
	if err != nil {
		t.Fatalf("newLocalBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Close() })

	for i := 0; i < 8; i++ {
		s := testSnapshot("srv")
		s.UUID = fmt.Sprintf("uuid-%d", i)
		if err := buf.enqueue(s); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	lost := buf.takePendingOverflowLost()
	if lost <= 0 {
		t.Fatalf("pending data loss=%d want >0 after trim", lost)
	}
}
