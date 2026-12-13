package render

import (
	"context"
	"sync/atomic"
)

// Pool provides a dedicated, bounded concurrency semaphore for PNG rendering, strictly
// decoupled from scheduler.Scheduler and Telegram polling goroutines (§4.2).
type Pool struct {
	sem      chan struct{}
	maxConc  int
	inFlight atomic.Int64
}

// NewPool creates a render concurrency pool with maxConcurrency slots (defaults to 1).
func NewPool(maxConcurrency int) *Pool {
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	return &Pool{
		sem:     make(chan struct{}, maxConcurrency),
		maxConc: maxConcurrency,
	}
}

// Acquire reserves one render slot or returns ctx.Err() if cancelled while waiting.
func (p *Pool) Acquire(ctx context.Context) error {
	if p == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.sem <- struct{}{}:
		p.inFlight.Add(1)
		return nil
	}
}

// Release returns one previously acquired render slot.
func (p *Pool) Release() {
	if p == nil {
		return
	}
	p.inFlight.Add(-1)
	<-p.sem
}

// InFlight returns the current number of active render jobs in the pool.
func (p *Pool) InFlight() int {
	if p == nil {
		return 0
	}
	return int(p.inFlight.Load())
}

// MaxConcurrency returns the configured concurrency cap of the pool.
func (p *Pool) MaxConcurrency() int {
	if p == nil {
		return 0
	}
	return p.maxConc
}
