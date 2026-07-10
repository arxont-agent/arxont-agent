//go:build !linux && !darwin && !windows

package main

import "context"

// cloudProviderHardwareID solo consulta metadata en Linux, macOS y Windows.
func cloudProviderHardwareID(ctx context.Context) string {
	_ = ctx
	return ""
}
