package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/inventory"
	v1 "github.com/gtese/argus/contracts/v1"
)

func isInventoryEvent(kind v1.EventKind) bool {
	switch kind {
	case v1.EventKindInventorySudo, v1.EventKindInventoryFW, v1.EventKindInventoryPatch:
		return true
	default:
		return false
	}
}

func inventoryEventDigest(event v1.Event) (string, error) {
	if !isInventoryEvent(event.Kind) {
		return "", fmt.Errorf("event %s is not an inventory event", event.Kind)
	}
	canonical, err := v1.CanonicalJSON(struct {
		Kind       v1.EventKind      `json:"kind"`
		Attributes map[string]string `json:"attributes"`
	}{
		Kind: event.Kind, Attributes: event.Attributes,
	})
	if err != nil {
		return "", fmt.Errorf("canonicalize inventory event: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func (r *Runner) loadInventoryDigests() map[string]string {
	if r.Store == nil {
		return map[string]string{}
	}
	digests, err := r.Store.LoadInventoryDigests()
	if err == nil {
		return digests
	}
	// The file is an optimization/baseline cache. A damaged cache must not stop
	// telemetry; treat it as first run and replace it after the next ack.
	log.Printf("argus-agent: reset inventory digest state: %v", err)
	return map[string]string{}
}

func (r *Runner) filterUnchangedInventory(events []v1.Event) ([]v1.Event, error) {
	digests := r.loadInventoryDigests()
	out := make([]v1.Event, 0, len(events))
	for _, event := range events {
		if !isInventoryEvent(event.Kind) {
			out = append(out, event)
			continue
		}
		digest, err := inventoryEventDigest(event)
		if err != nil {
			return nil, err
		}
		if digests[string(event.Kind)] == digest {
			continue
		}
		out = append(out, event)
	}
	return out, nil
}

func (r *Runner) updateInventoryDigests(batch v1.Batch) error {
	if r.Store == nil {
		return nil
	}
	digests := r.loadInventoryDigests()
	changed := false
	for _, event := range batch.Events {
		if !isInventoryEvent(event.Kind) {
			continue
		}
		digest, err := inventoryEventDigest(event)
		if err != nil {
			return err
		}
		if digests[string(event.Kind)] != digest {
			digests[string(event.Kind)] = digest
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := r.Store.SaveInventoryDigests(digests); err != nil {
		return fmt.Errorf("save inventory digests: %w", err)
	}
	return nil
}

func (r *Runner) buildBatchWithInventoryPolicy(
	snapshot inventory.Snapshot,
	records []behavior.Record,
	coverage behavior.Coverage,
	sequence uint64,
	previousHash string,
	options RunOptions,
) (v1.Batch, error) {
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
		return v1.Batch{}, err
	}
	filtered, err := r.filterUnchangedInventory(events)
	if err != nil {
		return v1.Batch{}, err
	}
	return BuildBatchFromEvents(filtered, sequence, previousHash, options)
}
