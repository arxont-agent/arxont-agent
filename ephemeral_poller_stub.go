//go:build !linux

package main

import "context"

// startEphemeralPoller es no-op en plataformas sin micro-polling de /proc.
func startEphemeralPoller(ctx context.Context) {}
