//go:build linux

package main

import "testing"

func TestDetectVirtualization_MockDMI(t *testing.T) {
	origVendor := readDMISysVendor
	origProduct := readDMIProductName
	origSystemd := runSystemdDetectVirt
	t.Cleanup(func() {
		readDMISysVendor = origVendor
		readDMIProductName = origProduct
		runSystemdDetectVirt = origSystemd
	})
	runSystemdDetectVirt = func() string { return "" }
	readDMISysVendor = func(string) string { return "VMware, Inc." }
	readDMIProductName = func() string { return "VMware Virtual Platform" }
	if got := detectVirtualization(); got != "vmware" {
		t.Fatalf("detect=%q want vmware", got)
	}
}

func TestDetectVirtualization_MockBareMetal(t *testing.T) {
	origVendor := readDMISysVendor
	origProduct := readDMIProductName
	origSystemd := runSystemdDetectVirt
	t.Cleanup(func() {
		readDMISysVendor = origVendor
		readDMIProductName = origProduct
		runSystemdDetectVirt = origSystemd
	})
	runSystemdDetectVirt = func() string { return VirtBareMetal }
	readDMISysVendor = func(string) string { return "" }
	readDMIProductName = func() string { return "" }
	if got := detectVirtualization(); got != VirtBareMetal {
		t.Fatalf("detect=%q want bare-metal", got)
	}
}
