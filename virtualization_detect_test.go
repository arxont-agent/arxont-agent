package main

import "testing"

func TestNormalizeVirtualizationLabel(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"":            VirtNone,
		"none":        VirtNone,
		"bare-metal":  VirtBareMetal,
		"baremetal":   VirtBareMetal,
		"oracle":      "virtualbox",
		"hyper-v":     "microsoft",
		"VMware":      "vmware",
	}
	for in, want := range cases {
		if got := normalizeVirtualizationLabel(in); got != want {
			t.Fatalf("normalize(%q)=%q want %q", in, got, want)
		}
	}
}

func TestClassifyDMIVirtualization(t *testing.T) {
	t.Parallel()
	cases := []struct {
		vendor, product, want string
	}{
		{"VMware, Inc.", "VMware Virtual Platform", "vmware"},
		{"QEMU", "Standard PC (Q35 + ICH9, 2009)", "qemu"},
		{"Microsoft Corporation", "Virtual Machine", "microsoft"},
		{"innotek GmbH", "VirtualBox", "virtualbox"},
		{"Xen", "HVM domU", "xen"},
		{"Dell Inc.", "PowerEdge R740", ""},
	}
	for _, tc := range cases {
		got := classifyDMIVirtualization(tc.vendor, tc.product)
		if got != tc.want {
			t.Fatalf("classify(%q,%q)=%q want %q", tc.vendor, tc.product, got, tc.want)
		}
	}
}

func TestMapSystemdDetectVirt(t *testing.T) {
	t.Parallel()
	if got := mapSystemdDetectVirt("none"); got != VirtBareMetal {
		t.Fatalf("none=%q want bare-metal", got)
	}
	if got := mapSystemdDetectVirt("kvm"); got != "kvm" {
		t.Fatalf("kvm=%q", got)
	}
}
