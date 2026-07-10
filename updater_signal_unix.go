//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// registerAutoUpdateSignal escucha SIGUSR1 para forzar tryAutoUpdate fuera del intervalo.
func registerAutoUpdateSignal(ch chan os.Signal) {
	signal.Notify(ch, syscall.SIGUSR1)
}

func unregisterAutoUpdateSignal(ch chan os.Signal) {
	signal.Stop(ch)
}
