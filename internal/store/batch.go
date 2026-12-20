package store

import (
	"context"
	"sync"
	"time"
)

// BatchWriter buffers live samples/health/queues in memory with a bounded queue
// and flushes to SQLite every flushInterval (default 60s) or immediately on Flush/Close.
// Per plan Section 3.1: abnormal termination may lose at most the uncommitted last batch.
type BatchWriter struct {
	st       *Store
	maxQueue int
	interval time.Duration

	mu      sync.Mutex
	samples []SampleRow
	health  []HealthRow
	queues  []QueueRow
	dropped int

	stopCh chan struct{}
	doneCh chan struct{}
}

func NewBatchWriter(st *Store, flushInterval time.Duration, maxQueue int) *BatchWriter {
	if flushInterval <= 0 {
		flushInterval = 60 * time.Second
	}
	if maxQueue <= 0 {
		maxQueue = 4096
	}
	bw := &BatchWriter{
		st:       st,
		maxQueue: maxQueue,
		interval: flushInterval,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	go bw.loop()
	return bw
}

func (b *BatchWriter) loop() {
	defer close(b.doneCh)
	tk := time.NewTicker(b.interval)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			_ = b.Flush(context.Background())
		case <-b.stopCh:
			_ = b.Flush(context.Background())
			return
		}
	}
}

func (b *BatchWriter) AddSample(r SampleRow) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.samples)+len(b.health)+len(b.queues) >= b.maxQueue {
		b.dropped++
		return false
	}
	b.samples = append(b.samples, r)
	return true
}

func (b *BatchWriter) AddHealth(r HealthRow) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.samples)+len(b.health)+len(b.queues) >= b.maxQueue {
		b.dropped++
		return false
	}
	b.health = append(b.health, r)
	return true
}

func (b *BatchWriter) AddQueue(r QueueRow) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.samples)+len(b.health)+len(b.queues) >= b.maxQueue {
		b.dropped++
		return false
	}
	b.queues = append(b.queues, r)
	return true
}

func (b *BatchWriter) Flush(ctx context.Context) error {
	b.mu.Lock()
	samples := b.samples
	health := b.health
	queues := b.queues
	b.samples = nil
	b.health = nil
	b.queues = nil
	b.mu.Unlock()

	var firstErr error
	if len(samples) > 0 {
		if _, _, err := b.st.UpsertSamples(ctx, samples); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(health) > 0 {
		if _, _, err := b.st.UpsertHealth(ctx, health); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(queues) > 0 {
		if _, _, err := b.st.UpsertQueues(ctx, queues); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (b *BatchWriter) Close() error {
	close(b.stopCh)
	<-b.doneCh
	return nil
}

func (b *BatchWriter) DroppedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}
