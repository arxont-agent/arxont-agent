// http_retry_after.go — interpreta Retry-After del backend en 429.
package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

func retryAfterFromHeader(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
		return time.Duration(sec) * time.Second
	}
	if when, err := http.ParseTime(raw); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

func coalesceRetryWait(defaultWait, headerWait time.Duration) time.Duration {
	if headerWait > 0 {
		return headerWait
	}
	return defaultWait
}
