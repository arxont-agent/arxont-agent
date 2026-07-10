package main

import (
	"testing"
)

// TestCollectorDiskCapacityFields verifica que Collect() rellena capacidad de disco
// en el entorno real (Linux: / y /var; Windows: C:; macOS: /).
func TestCollectorDiskCapacityFields(t *testing.T) {
	col, err := NewCollector("", 5, "auditoria")
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	t.Cleanup(func() { _ = col.Close() })

	snap, err := col.Collect()
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if snap.DiskRootTotalBytes == 0 {
		t.Fatal("disk_root_total_bytes: want > 0")
	}
	if snap.DiskRootUsedBytes == 0 {
		t.Fatal("disk_root_used_bytes: want > 0")
	}
	if snap.DiskVarTotalBytes == 0 {
		t.Fatal("disk_var_total_bytes: want > 0")
	}
	if snap.DiskVarUsedBytes == 0 {
		t.Fatal("disk_var_used_bytes: want > 0")
	}
	if snap.DiskRootUsedBytes > snap.DiskRootTotalBytes {
		t.Fatalf("root used %d > total %d", snap.DiskRootUsedBytes, snap.DiskRootTotalBytes)
	}
	if snap.DiskVarUsedBytes > snap.DiskVarTotalBytes {
		t.Fatalf("var used %d > total %d", snap.DiskVarUsedBytes, snap.DiskVarTotalBytes)
	}
}
