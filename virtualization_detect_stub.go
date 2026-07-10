//go:build !linux

package main

func detectVirtualizationPlatform() string {
	return VirtNone
}
