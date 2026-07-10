//go:build windows

package main

import (
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	bufferWindowsMaxRetries  = 5
	bufferWindowsRetryBaseMs = 100
)

func openWithRetry(path string, opts *bolt.Options, maxAttempts, baseMs int) (*bolt.DB, error) {
	for i := 0; i < maxAttempts; i++ {
		db, err := bolt.Open(path, 0o600, opts)
		if err == nil {
			return db, nil
		}
		if errors.Is(err, bolt.ErrTimeout) {
			return nil, err
		}
		if isWindowsSharingViolation(err) {
			logDebug("buffer_bbolt_open_retry", "reintento de apertura bbolt por sharing violation", bufferLogFields(path, "bbolt", map[string]any{
				"attempt": i + 1,
			}))
			time.Sleep(time.Duration(baseMs*(1<<i)) * time.Millisecond)
			continue
		}
		return nil, err
	}
	return nil, ErrBufferLockTimeout
}

func openBoltExclusive(path string) (*bolt.DB, error) {
	opts := &bolt.Options{Timeout: effectiveBufferLockTimeout()}
	return openWithRetry(path, opts, bufferWindowsMaxRetries, bufferWindowsRetryBaseMs)
}
