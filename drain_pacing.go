// drain_pacing.go — pausa entre batches de drain para no saturar el cupo de ingesta.
package main

import (
	"context"
	"os"
	"strings"
	"time"
)

const (
	defaultDrainBatchPace   = 2 * time.Second
	minDrainBatchPace       = 0
	maxDrainBatchPace       = 30 * time.Second
	drainBatchPaceEnvVar    = "ARXONT_DRAIN_BATCH_PACE"
)

func resolveDrainBatchPace() time.Duration {
	raw := strings.TrimSpace(os.Getenv(drainBatchPaceEnvVar))
	if raw == "" {
		return defaultDrainBatchPace
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minDrainBatchPace || d > maxDrainBatchPace {
		logWarn("config", "ARXONT_DRAIN_BATCH_PACE inválida; usando pausa por defecto entre batches de drain", map[string]any{
			"value":   raw,
			"default": defaultDrainBatchPace.String(),
		})
		return defaultDrainBatchPace
	}
	return d
}

func drainPaceBetweenBatches(ctx context.Context) error {
	pace := resolveDrainBatchPace()
	if pace <= 0 {
		return nil
	}
	return sleepCtx(ctx, pace)
}

func drainWaitAfterRateLimit(ctx context.Context, err error) {
	wait := retryAfterFromError(err)
	if wait <= 0 {
		return
	}
	_ = sleepCtx(ctx, wait)
}
