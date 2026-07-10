package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryHTTPSuccess(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	err := retryHTTP(context.Background(), 3, time.Millisecond, func() error {
		if calls.Add(1) == 1 {
			return newHTTPStatusError(503, "temporary")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls=%d want 2", calls.Load())
	}
}

func TestRetryHTTPAllFail(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	err := retryHTTP(context.Background(), 3, time.Millisecond, func() error {
		calls.Add(1)
		return newHTTPStatusError(503, "still down")
	})
	if err == nil {
		t.Fatal("expected error after 3 attempts")
	}
	if calls.Load() != 3 {
		t.Fatalf("calls=%d want 3", calls.Load())
	}
}

func TestRetryHTTPCancelContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	err := retryHTTP(ctx, 3, 2*time.Second, func() error {
		n := calls.Add(1)
		if n == 1 {
			cancel()
			return newHTTPStatusError(503, "retry me")
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got err=%v want context.Canceled", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1 (aborted before second attempt)", calls.Load())
	}
}

func TestRetryHTTPNoRetryOn4xx(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	err := retryHTTP(context.Background(), 3, time.Millisecond, func() error {
		calls.Add(1)
		return newHTTPStatusError(401, "unauthorized")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1 (no retry on 4xx)", calls.Load())
	}
}
