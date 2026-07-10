//go:build !linux

package main

import "context"

func notifyReady()     {}
func notifyStopping() {}
func startWatchdog(_ context.Context) {}
