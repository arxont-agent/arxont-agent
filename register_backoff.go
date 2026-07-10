// register_backoff.go — backoff exponencial tras 401 en register (evita martilleo).
package main

import (
	"sync"
	"time"
)

const (
	register401BackoffInitial = 1 * time.Minute
	register401BackoffMax     = 6 * time.Hour
)

var register401BackoffState struct {
	mu      sync.Mutex
	current time.Duration
}

func nextRegister401Backoff() time.Duration {
	register401BackoffState.mu.Lock()
	defer register401BackoffState.mu.Unlock()
	if register401BackoffState.current == 0 {
		register401BackoffState.current = register401BackoffInitial
		return register401BackoffState.current
	}
	next := register401BackoffState.current * 2
	if next > register401BackoffMax {
		next = register401BackoffMax
	}
	register401BackoffState.current = next
	return register401BackoffState.current
}

func resetRegister401Backoff() {
	register401BackoffState.mu.Lock()
	register401BackoffState.current = 0
	register401BackoffState.mu.Unlock()
}
