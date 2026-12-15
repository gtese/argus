package agent

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

type SnapshotCollector interface {
	Collect(ctx context.Context) (inventory.Snapshot, error)
}

type BatchSender interface {
	Send(ctx context.Context, batch v1.Batch) error
}

type Runner struct {
	Store     *state.Store
	Collector SnapshotCollector
	Sender    BatchSender
	Options   RunOptions
	RetryMin  time.Duration
	RetryMax  time.Duration
}

func (r *Runner) SendOnce(ctx context.Context) (v1.Batch, error) {
	if r.Store == nil || r.Collector == nil || r.Sender == nil {
		return v1.Batch{}, fmt.Errorf("runner dependencies are incomplete")
	}
	cursor, err := r.Store.LoadCursor()
	if err != nil {
		return v1.Batch{}, err
	}
	snapshot, err := r.Collector.Collect(ctx)
	if err != nil {
		return v1.Batch{}, fmt.Errorf("collect inventory: %w", err)
	}
	batch, err := BuildBatch(snapshot, cursor.NextSequence, cursor.PrevHash, r.Options)
	if err != nil {
		return v1.Batch{}, err
	}
	if err := r.Sender.Send(ctx, batch); err != nil {
		return v1.Batch{}, err
	}
	next := state.Cursor{
		NextSequence: cursor.NextSequence + uint64(len(batch.Events)),
		PrevHash:     batch.BatchHash,
	}
	if err := r.Store.SaveCursor(next); err != nil {
		return v1.Batch{}, fmt.Errorf("persist upload cursor: %w", err)
	}
	return batch, nil
}

func (r *Runner) Run(ctx context.Context) error {
	interval := r.Options.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	retryMin := r.RetryMin
	if retryMin <= 0 {
		retryMin = 5 * time.Second
	}
	retryMax := r.RetryMax
	if retryMax < retryMin {
		retryMax = time.Minute
	}
	var pending *v1.Batch
	retryDelay := retryMin
	for {
		if pending == nil {
			cursor, err := r.Store.LoadCursor()
			if err != nil {
				log.Printf("argus-agent: load cursor failed: %v", err)
				if !sleepContext(ctx, retryMin) {
					return ctx.Err()
				}
				continue
			}
			snapshot, err := r.Collector.Collect(ctx)
			if err != nil {
				log.Printf("argus-agent: inventory failed: %v", err)
				if !sleepContext(ctx, retryMin) {
					return ctx.Err()
				}
				continue
			}
			batch, err := BuildBatch(snapshot, cursor.NextSequence, cursor.PrevHash, r.Options)
			if err != nil {
				log.Printf("argus-agent: build batch failed: %v", err)
				if !sleepContext(ctx, retryMin) {
					return ctx.Err()
				}
				continue
			}
			pending = &batch
			retryDelay = retryMin
		}
		if err := r.Sender.Send(ctx, *pending); err != nil {
			log.Printf("argus-agent: upload failed, will retry: %v", err)
			if !sleepContext(ctx, retryDelay) {
				return ctx.Err()
			}
			retryDelay *= 2
			if retryDelay > retryMax {
				retryDelay = retryMax
			}
			continue
		}
		cursor := state.Cursor{NextSequence: nextSequence(*pending), PrevHash: pending.BatchHash}
		if err := r.Store.SaveCursor(cursor); err != nil {
			return fmt.Errorf("persist upload cursor: %w", err)
		}
		pending = nil
		retryDelay = retryMin
		if !sleepContext(ctx, interval) {
			return ctx.Err()
		}
	}
}

func nextSequence(b v1.Batch) uint64 {
	if len(b.Events) == 0 {
		return 1
	}
	return b.Events[len(b.Events)-1].Sequence + 1
}

func sleepContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
