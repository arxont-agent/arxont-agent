//go:build !linux

package main

func checkDiskSpace(path string) int64 {
	_ = path
	return -1
}
