//go:build !linux && !windows && !darwin

package main

import "fmt"

func NewCollector(_ string, _ int, _ string) (Collector, error) {
	return nil, fmt.Errorf("plataforma no soportada")
}
