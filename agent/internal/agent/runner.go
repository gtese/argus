package agent

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/inventory"
	"github.com/gtese/argus/agent/internal/networkpolicy"
	"github.com/gtese/argus/agent/internal/spool"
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
	Store               *state.Store
	Collector           SnapshotCollector
	Sender              BatchSender
	Options             RunOptions
	Behavior            behavior.Collector
	RDP                 behavior.Collector
	Content             behavior.Collector
	RetryMin            time.Duration
	RetryMax            time.Duration
	RefreshFingerprints func(context.Context) error
	OnHeartbeatSent     func(version string) error
	UpdateStatus        func() UpdateStatus
	Spool               *spool.Store
	NetworkPolicy       *networkpolicy.Detector
	coverageMu          sync.Mutex
	degradedKnown       bool
	degradedFingerprint string
	degradedDropped     uint64
}

type contentVisibilityProvider interface {
	VisibilityFor(executable string) string
}

func (r *Runner) SendOnce(ctx context.Context) (v1.Batch, error) {
	if r.Store == nil || r.Collector == nil || r.Sender == nil {
		return v1.Batch{}, fmt.Errorf("runner dependencies are incomplete")
	}
	if r.Spool != nil {
		return r.sendSpoolOnce(ctx)
	}
	cursor, err := r.Store.LoadCursor()
	if err != nil {
		return v1.Batch{}, err
	}
	batch, err := r.loadOrBuildPending(ctx, cursor)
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
	if err := r.Store.ClearPendingBatch(); err != nil {
		return v1.Batch{}, err
	}
	if err := r.updateInventoryDigests(batch); err != nil {
		log.Printf("argus-agent: persist inventory baseline failed: %v", err)
	}
	if r.OnHeartbeatSent != nil {
		if version := acceptedHeartbeatVersion(batch); version != "" {
			if err := r.OnHeartbeatSent(version); err != nil {
				return v1.Batch{}, fmt.Errorf("confirm agent activation: %w", err)
			}
		}
	}
	return batch, nil
}

func acceptedHeartbeatVersion(batch v1.Batch) string {
	for _, event := range batch.Events {
		if event.Kind == v1.EventKindClientHeartbeat && event.Attributes != nil {
			if version := event.Attributes["agent_version"]; version != "" {
				return version
			}
		}
	}
	return ""
}

func (r *Runner) loadOrBuildPending(ctx context.Context, cursor state.Cursor) (v1.Batch, error) {
	pending, err := r.Store.LoadPendingBatch()
	if err != nil {
		return v1.Batch{}, err
	}
	if pending != nil {
		if r.Options.Key == nil {
			return v1.Batch{}, fmt.Errorf("signing key is required for pending batch")
		}
		firstSequence := pending.Events[0].Sequence
		afterBatch := nextSequence(*pending)
		switch cursor.NextSequence {
		case afterBatch:
			if cursor.PrevHash != pending.BatchHash {
				return v1.Batch{}, fmt.Errorf("pending batch is inconsistent with persisted cursor")
			}
			if err := r.Store.ClearPendingBatch(); err != nil {
				return v1.Batch{}, err
			}
		case firstSequence:
			if !VerifyBatchSignature(&r.Options.Key.PublicKey, *pending) {
				return v1.Batch{}, fmt.Errorf("pending batch signature is invalid")
			}
			return *pending, nil
		default:
			return v1.Batch{}, fmt.Errorf("pending batch sequence %d is inconsistent with cursor %d", firstSequence, cursor.NextSequence)
		}
	}
	records, coverage := r.collectBehavior(ctx)
	snapshot, err := r.Collector.Collect(ctx)
	if err != nil {
		return v1.Batch{}, fmt.Errorf("collect inventory: %w", err)
	}
	options := r.Options
	if r.UpdateStatus != nil {
		options.Update = r.UpdateStatus()
	}
	batch, err := r.buildBatchWithInventoryPolicy(snapshot, records, coverage, cursor.NextSequence, cursor.PrevHash, options)
	if err != nil {
		return v1.Batch{}, err
	}
	if err := r.Store.SavePendingBatch(batch); err != nil {
		return v1.Batch{}, err
	}
	return batch, nil
}

func (r *Runner) Run(ctx context.Context) error {
	if r.Behavior != nil {
		if err := r.Behavior.Start(ctx); err != nil {
			log.Printf("argus-agent: behavior collector start failed, continuing degraded: %v", err)
		}
	}
	if r.Content != nil {
		if err := r.Content.Start(ctx); err != nil {
			log.Printf("argus-agent: content collector start failed, continuing degraded: %v", err)
		}
	}
	if r.RDP != nil {
		if err := r.RDP.Start(ctx); err != nil {
			log.Printf("argus-agent: RDP channel collector start failed, continuing degraded: %v", err)
		}
	}
	if r.RefreshFingerprints != nil {
		if err := r.RefreshFingerprints(ctx); err != nil {
			log.Printf("argus-agent: initial fingerprint refresh failed, using existing scanner: %v", err)
		}
	}
	if r.Spool != nil {
		return r.runSpool(ctx)
	}
	interval := r.collectionInterval(r.Options.Interval)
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
	retryDelay := retryMin
	if r.NetworkPolicy != nil {
		_, retryMin, retryMax = r.NetworkPolicy.Intervals(false)
		retryDelay = retryMin
	}
	for {
		cursor, err := r.Store.LoadCursor()
		if err != nil {
			log.Printf("argus-agent: load cursor failed: %v", err)
			if !sleepContext(ctx, retryMin) {
				return ctx.Err()
			}
			continue
		}
		batch, err := r.loadOrBuildPending(ctx, cursor)
		if err != nil {
			log.Printf("argus-agent: prepare batch failed: %v", err)
			if !sleepContext(ctx, retryMin) {
				return ctx.Err()
			}
			continue
		}
		if err := r.Sender.Send(ctx, batch); err != nil {
			log.Printf("argus-agent: upload failed, will retry: %v", err)
			if !sleepContextWake(ctx, retryDelay, r.contextWake()) {
				return ctx.Err()
			}
			retryDelay *= 2
			if retryDelay > retryMax {
				retryDelay = retryMax
			}
			continue
		}
		next := state.Cursor{NextSequence: nextSequence(batch), PrevHash: batch.BatchHash}
		if err := r.Store.SaveCursor(next); err != nil {
			return fmt.Errorf("persist upload cursor: %w", err)
		}
		if err := r.Store.ClearPendingBatch(); err != nil {
			return err
		}
		if err := r.updateInventoryDigests(batch); err != nil {
			log.Printf("argus-agent: persist inventory baseline failed: %v", err)
		}
		if r.OnHeartbeatSent != nil {
			if version := acceptedHeartbeatVersion(batch); version != "" {
				if err := r.OnHeartbeatSent(version); err != nil {
					log.Printf("argus-agent: update activation confirmation failed: %v", err)
				}
			}
		}
		if r.RefreshFingerprints != nil {
			if err := r.RefreshFingerprints(ctx); err != nil {
				log.Printf("argus-agent: fingerprint refresh failed, retaining current scanner: %v", err)
			}
		}
		retryDelay = retryMin
		nextInterval := r.uploadInterval(batch, interval)
		if !sleepContextWake(ctx, nextInterval, r.contextWake()) {
			return ctx.Err()
		}
	}
}

func (r *Runner) collectionInterval(base time.Duration) time.Duration {
	if r.NetworkPolicy != nil {
		return r.NetworkPolicy.CollectionInterval(base)
	}
	return base
}

func (r *Runner) uploadInterval(batch v1.Batch, fallback time.Duration) time.Duration {
	if r.NetworkPolicy == nil {
		return fallback
	}
	interval, _, _ := r.NetworkPolicy.Intervals(batchHasHighPriority(batch))
	return interval
}

func (r *Runner) contextWake() <-chan struct{} {
	if r.NetworkPolicy == nil {
		return nil
	}
	return r.NetworkPolicy.Wake()
}

func batchHasHighPriority(batch v1.Batch) bool {
	for _, event := range batch.Events {
		switch event.Kind {
		case v1.EventKindAuthFailure, v1.EventKindSudoExec, v1.EventKindContentMatch,
			v1.EventKindBrowserNavigate, v1.EventKindRemoteEgress:
			return true
		}
	}
	return false
}

func (r *Runner) collectBehavior(ctx context.Context) ([]behavior.Record, behavior.Coverage) {
	if r.Behavior == nil {
		return nil, behavior.Coverage{Mode: "disabled"}
	}
	records, coverage, err := r.Behavior.Collect(ctx)
	if err != nil {
		coverage = behavior.DefaultCoverage()
		coverage.Reasons = append(coverage.Reasons, "collector_error")
		return nil, coverage
	}
	if coverage.Mode == "" {
		coverage.Mode = "unknown"
	}
	if r.RDP != nil {
		rdpRecords, rdpCoverage, err := r.RDP.Collect(ctx)
		if err != nil {
			coverage.Degraded = true
			coverage.Reasons = append(coverage.Reasons, "rdp_collector_error")
		} else {
			records = append(records, rdpRecords...)
			if rdpCoverage.Mode != "" {
				coverage.Mode += "+" + rdpCoverage.Mode
			}
			mergeCoverageValues(&coverage.Reasons, "rdp_", rdpCoverage.Reasons)
			mergeCoverageValues(&coverage.Diagnostics, "rdp_", rdpCoverage.Diagnostics)
			if rdpCoverage.Degraded {
				coverage.Degraded = true
			}
			coverage.Dropped += rdpCoverage.Dropped
		}
	}
	if r.Content != nil {
		contentRecords, contentCoverage, err := r.Content.Collect(ctx)
		if err != nil {
			coverage.Degraded = true
			coverage.Reasons = append(coverage.Reasons, "content_collector_error")
		} else {
			records = append(records, contentRecords...)
			if contentCoverage.Mode != "" {
				coverage.Mode += "+" + contentCoverage.Mode
			}
			mergeCoverageValues(&coverage.Reasons, "content_", contentCoverage.Reasons)
			mergeCoverageValues(&coverage.Diagnostics, "content_", contentCoverage.Diagnostics)
			if contentCoverage.Degraded {
				coverage.Degraded = true
			}
			coverage.Dropped += contentCoverage.Dropped
		}
		if provider, ok := r.Content.(contentVisibilityProvider); ok && !coverage.Degraded {
			for i := range records {
				if records[i].Kind != v1.EventKindNetworkConnect || records[i].Process == nil {
					continue
				}
				if records[i].Attributes == nil {
					records[i].Attributes = make(map[string]string)
				}
				records[i].Attributes["content_visibility"] = provider.VisibilityFor(records[i].Process.Executable)
			}
		}
	}
	return records, coverage
}

func mergeCoverageValues(dst *[]string, prefix string, values []string) {
	for _, value := range values {
		if value == "" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(value, prefix) {
			value = prefix + value
		}
		found := false
		for _, existing := range *dst {
			if existing == value {
				found = true
				break
			}
		}
		if !found {
			*dst = append(*dst, value)
		}
	}
}

// shouldReportDegraded emits one operational health event when a collector
// enters a degraded state, changes its failure set, or loses additional
// records. Heartbeats continue to carry the current state on every sample.
func (r *Runner) shouldReportDegraded(coverage behavior.Coverage) bool {
	r.coverageMu.Lock()
	defer r.coverageMu.Unlock()
	if !coverage.Degraded {
		r.degradedKnown = false
		r.degradedFingerprint = ""
		r.degradedDropped = 0
		return false
	}
	reasons := append([]string(nil), coverage.Reasons...)
	sort.Strings(reasons)
	unique := reasons[:0]
	for _, reason := range reasons {
		if len(unique) == 0 || unique[len(unique)-1] != reason {
			unique = append(unique, reason)
		}
	}
	fingerprint := coverage.Mode + "\x00" + strings.Join(unique, "\x00")
	report := !r.degradedKnown || r.degradedFingerprint != fingerprint ||
		r.degradedDropped != coverage.Dropped
	if report {
		r.degradedKnown = true
		r.degradedFingerprint = fingerprint
		r.degradedDropped = coverage.Dropped
	}
	return report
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

func sleepContextWake(ctx context.Context, delay time.Duration, wake <-chan struct{}) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}

func waitContextWake(ctx context.Context, delay time.Duration, wake <-chan struct{}) (woke, ok bool) {
	if delay <= 0 {
		return false, ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-wake:
		return true, true
	case <-timer.C:
		return false, true
	}
}
