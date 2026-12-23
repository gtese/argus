package agent

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/behavior"
	"github.com/gtese/argus/agent/internal/inventory"
	v1 "github.com/gtese/argus/contracts/v1"
)

type RunOptions struct {
	DeviceID              string
	AgentVersion          string
	CertificateNotAfter   string
	Interval              time.Duration
	Key                   *ecdsa.PrivateKey
	Now                   func() time.Time
	Update                UpdateStatus
	Spool                 SpoolStatus
	NetworkContext        string
	SubmissionInterval    time.Duration
	SuppressDegradedEvent bool
}

type UpdateStatus struct {
	State           string
	PreviousVersion string
	TargetVersion   string
	RollbackCount   uint64
	Error           string
}

type SpoolStatus struct {
	Bytes           int64
	MaxBytes        int64
	DroppedEvents   uint64
	DroppedHigh     uint64
	DroppedLow      uint64
	CorruptEntries  uint64
	OldestDroppedAt time.Time
	NewestDroppedAt time.Time
}

var randomReader io.Reader = rand.Reader

func BuildBatch(snapshot inventory.Snapshot, sequence uint64, previousHash string, options RunOptions) (v1.Batch, error) {
	return BuildBatchWithBehavior(snapshot, nil, behavior.Coverage{Mode: "disabled"}, sequence, previousHash, options)
}

func BuildBatchWithBehavior(snapshot inventory.Snapshot, records []behavior.Record, coverage behavior.Coverage, sequence uint64, previousHash string, options RunOptions) (v1.Batch, error) {
	if sequence == 0 {
		return v1.Batch{}, errors.New("sequence must be positive")
	}
	if options.DeviceID == "" || options.Key == nil {
		return v1.Batch{}, errors.New("device ID and signing key are required")
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	trust := v1.ClockTrustUnreliable
	if snapshot.NTPSynchronized {
		trust = v1.ClockTrustReliable
	}
	events, err := snapshotEvents(snapshot, records, coverage, options.DeviceID, sequence, now, trust, options)
	if err != nil {
		return v1.Batch{}, err
	}
	return BuildBatchFromEvents(events, sequence, previousHash, options)
}

// BuildBatchFromEvents assigns the current chain sequence to already-collected
// events. Event IDs and collection timestamps remain unchanged, so a batch can
// be rebuilt or replayed exactly after a crash.
func BuildBatchFromEvents(events []v1.Event, sequence uint64, previousHash string, options RunOptions) (v1.Batch, error) {
	if sequence == 0 {
		return v1.Batch{}, errors.New("sequence must be positive")
	}
	if options.DeviceID == "" || options.Key == nil {
		return v1.Batch{}, errors.New("device ID and signing key are required")
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	ordered := make([]v1.Event, len(events))
	for i, source := range events {
		event := source
		event.SchemaVersion = v1.SchemaVersion
		event.DeviceID = options.DeviceID
		event.Sequence = sequence + uint64(i)
		if err := event.Validate(); err != nil {
			return v1.Batch{}, fmt.Errorf("validate queued event: %w", err)
		}
		ordered[i] = event
	}
	batchID, err := newID(now)
	if err != nil {
		return v1.Batch{}, fmt.Errorf("generate batch ID: %w", err)
	}
	batch := v1.Batch{
		SchemaVersion: v1.SchemaVersion,
		BatchID:       batchID,
		DeviceID:      options.DeviceID,
		PrevChainHash: previousHash,
		Events:        ordered,
	}
	if err := batch.Validate(); err != nil {
		return v1.Batch{}, fmt.Errorf("validate batch: %w", err)
	}
	hash, err := v1.ChainHash(previousHash, ordered)
	if err != nil {
		return v1.Batch{}, fmt.Errorf("compute chain hash: %w", err)
	}
	batch.BatchHash = hash
	signature, err := SignBatchHash(options.Key, hash)
	if err != nil {
		return v1.Batch{}, err
	}
	batch.Signature = signature
	return batch, nil
}

func snapshotEvents(snapshot inventory.Snapshot, behaviorRecords []behavior.Record, coverage behavior.Coverage, deviceID string, sequence uint64, now time.Time, trust v1.ClockTrust, options RunOptions) ([]v1.Event, error) {
	host := v1.Host{Hostname: snapshot.Hostname, IP: snapshot.IP}
	next := func(kind v1.EventKind, attributes map[string]string) (v1.Event, error) {
		eventID, err := newID(now)
		if err != nil {
			return v1.Event{}, fmt.Errorf("generate event ID: %w", err)
		}
		event := v1.Event{
			ID:            eventID,
			SchemaVersion: v1.SchemaVersion,
			DeviceID:      deviceID,
			Sequence:      sequence,
			CollectedAt:   now,
			ClockTrust:    trust,
			Kind:          kind,
			Host:          host,
			Attributes:    attributes,
		}
		sequence++
		return event, nil
	}
	intervalSeconds := int64(options.Interval / time.Second)
	if intervalSeconds < 1 {
		intervalSeconds = 1
	}
	events := make([]v1.Event, 0, 4)
	behaviorReasons := strings.Join(coverage.Reasons, ",")
	heartbeatAttributes := map[string]string{
		"agent_version":        options.AgentVersion,
		"interval_seconds":     strconv.FormatInt(intervalSeconds, 10),
		"ntp_synchronized":     strconv.FormatBool(snapshot.NTPSynchronized),
		"reboot_required":      strconv.FormatBool(snapshot.RebootRequired),
		"os_name":              snapshot.OSName,
		"os_version":           snapshot.OSVersion,
		"kernel_version":       snapshot.KernelVersion,
		"installed_packages":   strconv.Itoa(snapshot.InstalledPackages),
		"available_updates":    strconv.Itoa(snapshot.AvailableUpdates),
		"update_check":         snapshot.UpdateCheck,
		"mounts":               formatMounts(snapshot.Mounts),
		"behavior_mode":        coverage.Mode,
		"behavior_degraded":    strconv.FormatBool(coverage.Degraded),
		"behavior_reasons":     behaviorReasons,
		"behavior_diagnostics": strings.Join(coverage.Diagnostics, ","),
		"behavior_dropped":     strconv.FormatUint(coverage.Dropped, 10),
	}
	if options.Update.State != "" {
		heartbeatAttributes["update_state"] = options.Update.State
		heartbeatAttributes["previous_version"] = options.Update.PreviousVersion
		heartbeatAttributes["update_target_version"] = options.Update.TargetVersion
		heartbeatAttributes["rollback_count"] = strconv.FormatUint(options.Update.RollbackCount, 10)
		if options.Update.Error != "" {
			message := strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return ' '
				}
				return r
			}, options.Update.Error)
			if len(message) > 256 {
				message = message[:256]
			}
			heartbeatAttributes["update_error"] = message
		}
	}
	if options.Spool.MaxBytes > 0 {
		heartbeatAttributes["spool_bytes"] = strconv.FormatInt(options.Spool.Bytes, 10)
		heartbeatAttributes["spool_max_bytes"] = strconv.FormatInt(options.Spool.MaxBytes, 10)
		heartbeatAttributes["spool_dropped_events"] = strconv.FormatUint(options.Spool.DroppedEvents, 10)
		heartbeatAttributes["spool_dropped_high"] = strconv.FormatUint(options.Spool.DroppedHigh, 10)
		heartbeatAttributes["spool_dropped_low"] = strconv.FormatUint(options.Spool.DroppedLow, 10)
		heartbeatAttributes["spool_corrupt_entries"] = strconv.FormatUint(options.Spool.CorruptEntries, 10)
		if !options.Spool.OldestDroppedAt.IsZero() {
			heartbeatAttributes["spool_oldest_dropped_at"] = options.Spool.OldestDroppedAt.UTC().Format(time.RFC3339Nano)
			heartbeatAttributes["spool_newest_dropped_at"] = options.Spool.NewestDroppedAt.UTC().Format(time.RFC3339Nano)
		}
	}
	if options.CertificateNotAfter != "" {
		heartbeatAttributes["certificate_not_after"] = options.CertificateNotAfter
	}
	if options.NetworkContext != "" {
		heartbeatAttributes["network_context"] = options.NetworkContext
	}
	if options.SubmissionInterval > 0 {
		seconds := int64(options.SubmissionInterval / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		heartbeatAttributes["submission_interval_seconds"] = strconv.FormatInt(seconds, 10)
	}
	specs := []struct {
		kind       v1.EventKind
		attributes map[string]string
	}{
		{v1.EventKindClientHeartbeat, heartbeatAttributes},
		{v1.EventKindInventorySudo, map[string]string{
			"uid_zero_accounts": strings.Join(snapshot.UIDZeroAccounts, ","),
			"sudo_members":      strings.Join(snapshot.SudoMembers, ","),
			"sudoers_files":     strconv.Itoa(snapshot.SudoersFiles),
			"sudoers_digest":    snapshot.SudoersDigest,
		}},
		{v1.EventKindInventoryFW, map[string]string{
			"service_active":  snapshot.Firewall.ServiceActive,
			"zone":            snapshot.Firewall.Zone,
			"target":          snapshot.Firewall.Target,
			"services":        strings.Join(snapshot.Firewall.Services, ","),
			"ports":           strings.Join(snapshot.Firewall.Ports, ","),
			"rich_rule_count": strconv.Itoa(snapshot.Firewall.RichRuleCount),
			"rule_engine":     snapshot.Firewall.RuleEngine,
			"rule_count":      strconv.Itoa(snapshot.Firewall.RuleCount),
			"rule_digest":     snapshot.Firewall.RuleDigest,
			"listen_ports":    strings.Join(snapshot.Firewall.ListenPorts, ","),
		}},
		{v1.EventKindInventoryPatch, map[string]string{
			"installed_packages": strconv.Itoa(snapshot.InstalledPackages),
			"available_updates":  strconv.Itoa(snapshot.AvailableUpdates),
			"update_check":       snapshot.UpdateCheck,
			"reboot_required":    strconv.FormatBool(snapshot.RebootRequired),
			"kernel_version":     snapshot.KernelVersion,
		}},
	}
	for _, spec := range specs {
		event, err := next(spec.kind, spec.attributes)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if coverage.Degraded && !options.SuppressDegradedEvent {
		event, err := next(v1.EventKindClientDegraded, map[string]string{
			"mode":    coverage.Mode,
			"reasons": behaviorReasons,
			"dropped": strconv.FormatUint(coverage.Dropped, 10),
		})
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	for _, record := range behaviorRecords {
		if len(events) >= DefaultMaxEventsPerBatch {
			break
		}
		observedAt := record.ObservedAt.UTC()
		if observedAt.IsZero() {
			observedAt = now
		}
		event, err := next(record.Kind, cloneAttributes(record.Attributes))
		if err != nil {
			return nil, err
		}
		event.CollectedAt = observedAt
		event.Actor = cloneActor(record.Actor)
		event.Process = cloneProcess(record.Process)
		event.Flow = cloneFlow(record.Flow)
		event.Content = cloneContent(record.Content)
		if event.Process != nil {
			event.Process.Args = v1.RedactArgs(event.Process.Args)
			maxArgs := behavior.MaxCapturedProcessArgs(event.Process.Executable)
			if len(event.Process.Args) > maxArgs {
				event.Process.Args = event.Process.Args[:maxArgs]
			}
		}
		if event.Flow != nil && event.Flow.DomainVisibility == "" {
			event.Flow.DomainVisibility = v1.VisibilityUnknown
		}
		if err := event.Validate(); err != nil {
			return nil, fmt.Errorf("validate behavior event: %w", err)
		}
		events = append(events, event)
	}
	return events, nil
}

const (
	DefaultMaxArgs           = behavior.DefaultMaxArgs
	DefaultMaxEventsPerBatch = 4096
)

func cloneActor(actor *v1.Actor) *v1.Actor {
	if actor == nil {
		return nil
	}
	value := *actor
	return &value
}

func cloneProcess(process *v1.Process) *v1.Process {
	if process == nil {
		return nil
	}
	value := *process
	value.Args = append([]string(nil), process.Args...)
	return &value
}

func cloneContent(content *v1.ContentEvidence) *v1.ContentEvidence {
	if content == nil {
		return nil
	}
	value := *content
	value.RuleIDs = append([]string(nil), content.RuleIDs...)
	return &value
}

func cloneFlow(flow *v1.Flow) *v1.Flow {
	if flow == nil {
		return nil
	}
	value := *flow
	return &value
}

func cloneAttributes(attributes map[string]string) map[string]string {
	if attributes == nil {
		return nil
	}
	clone := make(map[string]string, len(attributes))
	for key, value := range attributes {
		clone[key] = value
	}
	return clone
}

func formatMounts(mounts []inventory.Mount) string {
	var pairs []string
	for _, mount := range mounts {
		pairs = append(pairs, mount.Target+":"+mount.FSType)
	}
	return strings.Join(pairs, ",")
}

func SignBatchHash(key *ecdsa.PrivateKey, batchHash string) (string, error) {
	digest, err := hex.DecodeString(batchHash)
	if err != nil || len(digest) != sha256.Size {
		return "", errors.New("batch hash must be 64 hex characters")
	}
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		return "", fmt.Errorf("sign batch hash: %w", err)
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

func VerifyBatchSignature(key *ecdsa.PublicKey, batch v1.Batch) bool {
	digest, err := hex.DecodeString(batch.BatchHash)
	if err != nil || len(digest) != sha256.Size {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(batch.Signature)
	if err != nil {
		return false
	}
	return ecdsa.VerifyASN1(key, digest, signature)
}

func newID(now time.Time) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(randomReader, b[:]); err != nil {
		return "", fmt.Errorf("read cryptographic randomness: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		now.Unix()&0xffffffff,
		uint16(b[4])<<8|uint16(b[5]),
		uint16(b[6])<<8|uint16(b[7]),
		uint16(b[8])<<8|uint16(b[9]),
		uint64(b[10])<<40|uint64(b[11])<<32|uint64(b[12])<<24|uint64(b[13])<<16|uint64(b[14])<<8|uint64(b[15]),
	), nil
}
