//go:build !linux && !windows && !darwin

package main

func platformStableHardwareID() string { return "" }
