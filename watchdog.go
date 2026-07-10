//go:build linux

package main

import (
	"context"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"
)

// notifyReady envía READY=1 a systemd. Falla silenciosamente si no hay systemd.
func notifyReady() {
	_, _ = daemon.SdNotify(false, daemon.SdNotifyReady)
}

// notifyStopping envía STOPPING=1 antes de syscall.Exec en autoupdate.
func notifyStopping() {
	_, _ = daemon.SdNotify(false, "STOPPING=1")
}

// startWatchdog envía WATCHDOG=1 a systemd cada 10s hasta que ctx se cancele.
// Falla silenciosamente en entornos sin systemd.
func startWatchdog(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = daemon.SdNotify(false, daemon.SdNotifyWatchdog)
			}
		}
	}()
}
