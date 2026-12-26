package tracker

import "time"

// PoolSummary is what one client library's connections did over a session.
type PoolSummary struct {
	PoolID       string
	MaxConns     int
	CurrentConns int
	AcquireCount int
	ReleaseCount int
	ReleaseRatio float64
	LastAcquire  time.Time
}
