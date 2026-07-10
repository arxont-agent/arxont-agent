package main

import "sync/atomic"

// collectionCycleActive cuenta ciclos de recolección en curso (autoupdate espera a 0 antes de reiniciar).
var collectionCycleActive atomic.Int32

func beginCollectionCycle() {
	collectionCycleActive.Add(1)
}

func endCollectionCycle() {
	collectionCycleActive.Add(-1)
}

func collectionCycleInProgress() bool {
	return collectionCycleActive.Load() > 0
}
