//go:build !linux

package main

func linuxDMIHardwareID() string {
	return ""
}
