//go:build !unix

package main

import "os"

// registerAutoUpdateSignal no-op: SIGUSR1 no existe en Windows.
func registerAutoUpdateSignal(ch chan os.Signal) {}

func unregisterAutoUpdateSignal(ch chan os.Signal) {}
