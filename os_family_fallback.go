//go:build !linux && !windows && !darwin

package main

func currentOSFamily() string { return "linux" }
