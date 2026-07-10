//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	dmiSysVendorPath   = "/sys/class/dmi/id/sys_vendor"
	dmiProductNamePath = "/sys/class/dmi/id/product_name"
	systemdDetectVirt  = "systemd-detect-virt"
	virtDetectTimeout  = 500 * time.Millisecond
)

var (
	readDMISysVendor   = readLinuxDMIFile
	readDMIProductName = func() string { return readLinuxDMIFile(dmiProductNamePath) }
	runSystemdDetectVirt = execSystemdDetectVirt
)

func detectVirtualizationPlatform() string {
	if v := runSystemdDetectVirt(); v != "" {
		return v
	}
	if v := classifyDMIVirtualization(readDMISysVendor(dmiSysVendorPath), readDMIProductName()); v != "" {
		return v
	}
	if readDMISysVendor(dmiSysVendorPath) != "" || readDMIProductName() != "" {
		return VirtBareMetal
	}
	return VirtNone
}

func readLinuxDMIFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func execSystemdDetectVirt() string {
	ctx, cancel := context.WithTimeout(context.Background(), virtDetectTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemdDetectVirt, "-q").Output()
	if err != nil {
		return ""
	}
	return mapSystemdDetectVirt(strings.TrimSpace(string(out)))
}
