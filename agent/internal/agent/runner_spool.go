package agent

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"time"

	"github.com/gtese/argus/agent/internal/networkpolicy"
	"github.com/gtese/argus/agent/internal/spool"
	"github.com/gtese/argus/agent/internal/state"
	v1 "github.com/gtese/argus/contracts/v1"
)

func (r *Runner) collectIntoSpool(ctx context.Context) error {
	records, coverage := r.collectBehavior(ctx)
	snapshot, err := r.Collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("collect inventory: %w", err)
	}
	options := r.spoolRunOptions()
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	trust := v1.ClockTrustUnreliable
	if snapshot.NTPSynchronized {
		trust = v1.ClockTrustReliable
	}
	options.SuppressDegradedEvent = !r.shouldReportDegraded(coverage)
	events, err := snapshotEvents(
		snapshot, records, coverage, options.DeviceID, 1,
		nowFn().UTC(), trust, options,
	)
	if err != nil {
		return err
	}
	events, err = r.filterUnchangedInventory(events)
	if err != nil {
		return err
	}
	var high, low []v1.Event
	for _, event := range events {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("validate collected event: %w", err)
		}
		switch event.Kind {
		case v1.EventKindProcessExec, v1.EventKindProcessExit, v1.EventKindNetworkConnect:
			low = append(low, event)
		default:
			high = append(high, event)
		}
	}
	if err := r.Spool.Enqueue(spool.PriorityHigh, high); err != nil {
		return fmt.Errorf("enqueue high-priority events: %w", err)
	}
	if err := r.Spool.Enqueue(spool.PriorityLow, low); err != nil {
		return fmt.Errorf("enqueue low-priority events: %w", err)
	}
	return nil
}

func (r *Runner) spoolRunOptions() RunOptions {
	options := r.Options
	if r.UpdateStatus != nil {
		options.Update = r.UpdateStatus()
	}
	if r.Spool != nil {
		stats := r.Spool.Stats()
		options.Spool = SpoolStatus{
			Bytes: stats.Bytes, MaxBytes: r.Spool.Capacity(),
			DroppedEvents: stats.DroppedEvents, DroppedHigh: stats.DroppedHigh,
			DroppedLow: stats.DroppedLow, CorruptEntries: stats.CorruptEntries,
			OldestDroppedAt: stats.OldestDroppedAt, NewestDroppedAt: stats.NewestDroppedAt,
		}
	}
	if r.NetworkPolicy != nil {
		options.NetworkContext = string(r.NetworkPolicy.Context())
		options.SubmissionInterval, _, _ = r.NetworkPolicy.Intervals(false)
	}
	return options
}

func (r *Runner) migrateLegacyPending() error {
	cursor, err := r.Store.LoadCursor()
	if err != nil {
		return err
	}
	legacy, err := r.Store.LoadPendingBatch()
	if err != nil || legacy == nil {
		return err
	}
	pending, err := r.Spool.LoadPending()
	if err != nil {
		return err
	}
	if pending != nil {
		left, leftErr := v1.CanonicalJSON(*legacy)
		right, rightErr := v1.CanonicalJSON(pending.Batch)
		if leftErr == nil && rightErr == nil && bytes.Equal(left, right) {
			return r.Store.ClearPendingBatch()
		}
		return fmt.Errorf("both encrypted and legacy pending batches exist")
	}
	first := legacy.Events[0].Sequence
	after := nextSequence(*legacy)
	switch cursor.NextSequence {
	case after:
		if cursor.PrevHash != legacy.BatchHash {
			return fmt.Errorf("legacy pending batch is inconsistent with cursor")
		}
		return r.Store.ClearPendingBatch()
	case first:
		if err := r.Spool.AdoptLegacyPending(*legacy); err != nil {
			return err
		}
		return r.Store.ClearPendingBatch()
	default:
		return fmt.Errorf("legacy pending sequence is inconsistent with cursor")
	}
}

func (r *Runner) pendingFromSpool(cursor state.Cursor) (*spool.Pending, error) {
	for {
		pending, err := r.Spool.LoadPending()
		if err != nil {
			return nil, err
		}
		if pending != nil {
			first := pending.Batch.Events[0].Sequence
			after := nextSequence(pending.Batch)
			if cursor.NextSequence == after && cursor.PrevHash == pending.Batch.BatchHash {
				if err := r.Spool.Ack(pending.EntryID); err != nil {
					return nil, err
				}
				if err := r.Spool.ClearPending(); err != nil {
					return nil, err
				}
				continue
			}
			if cursor.NextSequence != first || cursor.PrevHash != pending.Batch.PrevChainHash {
				return nil, fmt.Errorf("pending batch is inconsistent with cursor")
			}
			if r.Options.Key == nil || !VerifyBatchSignature(&r.Options.Key.PublicKey, pending.Batch) {
				return nil, fmt.Errorf("pending batch signature is invalid")
			}
			return pending, nil
		}
		entry, err := r.Spool.Peek()
		if err != nil {
			return nil, err
		}
		if entry == nil {
			return nil, nil
		}
		batch, err := BuildBatchFromEvents(entry.Events, cursor.NextSequence, cursor.PrevHash, r.spoolRunOptions())
		if err != nil {
			return nil, fmt.Errorf("build batch from spool: %w", err)
		}
		next := spool.Pending{EntryID: entry.ID, Batch: batch}
		if err := r.Spool.SavePending(next); err != nil {
			return nil, err
		}
		return &next, nil
	}
}

func (r *Runner) acceptPending(cursor state.Cursor, pending *spool.Pending) error {
	next := state.Cursor{
		NextSequence: nextSequence(pending.Batch),
		PrevHash:     pending.Batch.BatchHash,
	}
	if err := r.Store.SaveCursor(next); err != nil {
		return fmt.Errorf("persist upload cursor: %w", err)
	}
	if err := r.Spool.Ack(pending.EntryID); err != nil {
		return fmt.Errorf("ack spool entry: %w", err)
	}
	if err := r.Spool.ClearPending(); err != nil {
		return fmt.Errorf("clear pending batch: %w", err)
	}
	if err := r.updateInventoryDigests(pending.Batch); err != nil {
		log.Printf("argus-agent: persist inventory baseline failed: %v", err)
	}
	if r.OnHeartbeatSent != nil {
		if version := acceptedHeartbeatVersion(pending.Batch); version != "" {
			if err := r.OnHeartbeatSent(version); err != nil {
				log.Printf("argus-agent: update activation confirmation failed: %v", err)
			}
		}
	}
	if r.RefreshFingerprints != nil {
		if err := r.RefreshFingerprints(context.Background()); err != nil {
			log.Printf("argus-agent: fingerprint refresh failed, retaining current scanner: %v", err)
		}
	}
	_ = cursor
	return nil
}

func (r *Runner) sendSpoolOnce(ctx context.Context) (v1.Batch, error) {
	if err := r.migrateLegacyPending(); err != nil {
		return v1.Batch{}, err
	}
	if !r.Spool.HasEntries() {
		if err := r.collectIntoSpool(ctx); err != nil {
			return v1.Batch{}, err
		}
	}
	cursor, err := r.Store.LoadCursor()
	if err != nil {
		return v1.Batch{}, err
	}
	pending, err := r.pendingFromSpool(cursor)
	if err != nil {
		return v1.Batch{}, err
	}
	if pending == nil {
		return v1.Batch{}, fmt.Errorf("spool has no batch to send")
	}
	if err := r.Sender.Send(ctx, pending.Batch); err != nil {
		return v1.Batch{}, err
	}
	if err := r.acceptPending(cursor, pending); err != nil {
		return v1.Batch{}, err
	}
	return pending.Batch, nil
}

func (r *Runner) runSpool(ctx context.Context) error {
	if err := r.migrateLegacyPending(); err != nil {
		return err
	}
	baseInterval := r.Options.Interval
	if baseInterval <= 0 {
		baseInterval = time.Minute
	}
	retryMin := r.RetryMin
	if retryMin <= 0 {
		retryMin = 5 * time.Second
	}
	retryMax := r.RetryMax
	if retryMax < retryMin {
		retryMax = time.Minute
	}
	if r.NetworkPolicy != nil {
		_, retryMin, retryMax = r.NetworkPolicy.Intervals(false)
	}
	retryDelay := retryMin
	var nextCollect time.Time
	var nextAttempt time.Time
	wake := r.contextWake()
	for {
		now := time.Now()
		if nextCollect.IsZero() || !now.Before(nextCollect) {
			if err := r.collectIntoSpool(ctx); err != nil {
				log.Printf("argus-agent: collect into spool failed: %v", err)
			} else {
				if nextAttempt.IsZero() {
					nextAttempt = time.Now()
				}
			}
			nextCollect = time.Now().Add(r.collectionInterval(baseInterval))
		}
		cursor, err := r.Store.LoadCursor()
		if err != nil {
			if !sleepContext(ctx, retryMin) {
				return ctx.Err()
			}
			continue
		}
		hasWork := r.Spool.HasEntries()
		if hasWork && (nextAttempt.IsZero() || !now.Before(nextAttempt)) {
			pending, err := r.pendingFromSpool(cursor)
			if err != nil {
				log.Printf("argus-agent: prepare spool batch failed: %v", err)
				if !sleepContext(ctx, retryMin) {
					return ctx.Err()
				}
				continue
			}
			if pending != nil {
				if err := r.Sender.Send(ctx, pending.Batch); err != nil {
					log.Printf("argus-agent: upload failed, retaining encrypted spool: %v", err)
					nextAttempt = time.Now().Add(retryDelay)
					retryDelay *= 2
					if retryDelay > retryMax {
						retryDelay = retryMax
					}
					continue
				}
				if err := r.acceptPending(cursor, pending); err != nil {
					return err
				}
				highPriority := batchHasHighPriority(pending.Batch)
				uploadInterval := r.uploadInterval(pending.Batch, baseInterval)
				if r.Spool.HasEntries() &&
					(r.NetworkPolicy == nil || r.NetworkPolicy.Context() != networkpolicy.ContextExternal) &&
					uploadInterval > time.Second {
					// Drain a reconnect backlog promptly without creating an
					// unbounded send loop.
					uploadInterval = time.Second
				}
				if r.NetworkPolicy != nil {
					_, retryMin, retryMax = r.NetworkPolicy.Intervals(highPriority)
				}
				retryDelay = retryMin
				nextAttempt = time.Now().Add(uploadInterval)
				if highPriority && time.Until(nextCollect) > uploadInterval {
					nextCollect = time.Now().Add(uploadInterval)
				}
				continue
			}
		}
		now = time.Now()
		wait := time.Until(nextCollect)
		hasWork = r.Spool.HasEntries()
		if hasWork && !nextAttempt.IsZero() {
			untilAttempt := time.Until(nextAttempt)
			if wait <= 0 || untilAttempt < wait {
				wait = untilAttempt
			}
		}
		if wait < 0 {
			wait = 0
		}
		woke, ok := waitContextWake(ctx, wait, wake)
		if !ok {
			return ctx.Err()
		}
		if woke {
			nextCollect = time.Time{}
			nextAttempt = time.Time{}
			if r.NetworkPolicy != nil {
				_, retryMin, retryMax = r.NetworkPolicy.Intervals(false)
				retryDelay = retryMin
			}
		}
	}
}
