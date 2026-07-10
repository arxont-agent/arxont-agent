//go:build !windows

package main

import bolt "go.etcd.io/bbolt"

func openBoltExclusive(path string) (*bolt.DB, error) {
	return bolt.Open(path, 0o600, &bolt.Options{Timeout: effectiveBufferLockTimeout()})
}
