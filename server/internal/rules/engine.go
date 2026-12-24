package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

const (
	DefaultInterval           = time.Minute
	DefaultOfflineAfter       = 15 * time.Minute
	DefaultCertificateWindow  = 30 * 24 * time.Hour
	DefaultQueueWarning       = 80.0
	DefaultAggregationWindow  = 5 * time.Minute
	DefaultJobLookback        = 24 * time.Hour
	DefaultRemoteSessionBytes = 1 << 20
	maxEvidenceItems          = 64
	maxEvidenceText           = 256
)

type Repository interface {
	ListDevices(context.Context) ([]store.Device, error)
	ListEventsPage(context.Context, store.EventQuery) ([]store.EventRecord, bool, error)
	GetRuleBaseline(context.Context, string, string) (store.RuleBaseline, error)
	SaveRuleBaseline(context.Context, store.RuleBaseline) error
	UpsertAlert(context.Context, store.Alert, time.Time, time.Duration) (store.Alert, error)
	ArchiveMetrics(context.Context) (store.ArchiveMetrics, error)
	ListDestinationRules(context.Context) ([]store.DestinationRule, error)
}

type OpsRepository interface {
	ListScanRuns(context.Context, int) ([]store.ScanRun, error)
	ListDeployments(context.Context, int) ([]store.DeploymentJob, error)
}

type Config struct {
	Interval           time.Duration
	OfflineAfter       time.Duration
	CertificateWindow  time.Duration
	QueueWarning       float64
	AggregationWindow  time.Duration
	JobLookback        time.Duration
	SystemChangeAlerts bool
	RemoteSessionBytes int64
	Now                func() time.Time
}

type Engine struct {
	repo Repository
	ops  OpsRepository
	cfg  Config
}

func New(repo Repository, ops OpsRepository, cfg Config) *Engine {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = DefaultOfflineAfter
	}
	if cfg.CertificateWindow <= 0 {
		cfg.CertificateWindow = DefaultCertificateWindow
	}
	if cfg.QueueWarning <= 0 {
		cfg.QueueWarning = DefaultQueueWarning
	}
	if cfg.AggregationWindow <= 0 {
		cfg.AggregationWindow = DefaultAggregationWindow
	}
	if cfg.JobLookback <= 0 {
		cfg.JobLookback = DefaultJobLookback
	}
	if cfg.RemoteSessionBytes <= 0 {
		cfg.RemoteSessionBytes = DefaultRemoteSessionBytes
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Engine{repo: repo, ops: ops, cfg: cfg}
}

func (e *Engine) Run(ctx context.Context, onError func(error)) {
	if e == nil || e.repo == nil {
		return
	}
	evaluate := func() {
		if _, err := e.Evaluate(ctx, e.cfg.Now().UTC()); err != nil && onError != nil {
			onError(err)
		}
	}
	evaluate()
	ticker := time.NewTicker(e.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evaluate()
		}
	}
}

func (e *Engine) Evaluate(ctx context.Context, now time.Time) ([]store.Alert, error) {
	now = now.UTC()
	devices, err := e.repo.ListDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("list devices for alert rules: %w", err)
	}
	var created []store.Alert
	emit := func(candidate store.Alert, window time.Duration) error {
		alert, err := e.repo.UpsertAlert(ctx, candidate, now, window)
		if err != nil {
			return err
		}
		created = append(created, alert)
		return nil
	}
	for _, device := range devices {
		if device.Role == store.DeviceRoleGateway {
			continue
		}
		if err := e.evaluateOffline(device, now, emit); err != nil {
			return created, err
		}
		latest, err := e.latestEvent(ctx, device.ID, string(v1.EventKindClientHeartbeat))
		if err != nil {
			return created, err
		}
		if latest != nil {
			if err := e.evaluateHeartbeat(ctx, device, *latest, now, emit); err != nil {
				return created, err
			}
		}
		if err := e.evaluateCertificate(device, latest, now, emit); err != nil {
			return created, err
		}
		if e.cfg.SystemChangeAlerts {
			for _, kind := range []string{string(v1.EventKindInventorySudo), string(v1.EventKindInventoryFW)} {
				event, err := e.latestEvent(ctx, device.ID, kind)
				if err != nil {
					return created, err
				}
				if event == nil {
					continue
				}
				switch kind {
				case string(v1.EventKindInventorySudo):
					err = e.evaluateSudo(ctx, device.ID, *event, now, emit)
				case string(v1.EventKindInventoryFW):
					err = e.evaluateFirewall(ctx, device.ID, *event, now, emit)
				}
				if err != nil {
					return created, err
				}
			}
		}
		if err := e.evaluateRemoteSessionEgress(ctx, device.ID, now, emit); err != nil {
			return created, err
		}
	}
	if err := e.evaluateJobs(ctx, now, emit); err != nil {
		return created, err
	}
	return created, nil
}

func (e *Engine) latestEvent(ctx context.Context, deviceID, kind string) (*v1.Event, error) {
	events, _, err := e.repo.ListEventsPage(ctx, store.EventQuery{
		DeviceID: deviceID, Kind: kind, Limit: 1,
		IncludeInternal: kind == string(v1.EventKindClientHeartbeat),
	})
	if err != nil {
		return nil, fmt.Errorf("load latest %s event: %w", kind, err)
	}
	if len(events) == 0 {
		return nil, nil
	}
	event := events[0].Event
	return &event, nil
}

func (e *Engine) evaluateOffline(device store.Device, now time.Time, emit func(store.Alert, time.Duration) error) error {
	since := device.EnrolledAt
	if device.LastSeenAt != nil {
		since = *device.LastSeenAt
	}
	age := now.Sub(since)
	if age <= e.cfg.OfflineAfter {
		return nil
	}
	return emit(store.Alert{
		DedupeKey: "client_offline:" + device.ID, Kind: "client_offline", Severity: "high",
		Title:    "Managed client is offline",
		Message:  fmt.Sprintf("%s has not reported for %s", device.Hostname, age.Round(time.Second)),
		DeviceID: device.ID, Subject: device.Hostname, Resource: device.IP,
		Evidence: map[string]any{
			"last_seen_at": since.Format(time.RFC3339), "age_seconds": int64(age.Seconds()),
			"threshold_seconds": int64(e.cfg.OfflineAfter.Seconds()),
		},
		OccurrenceCount: 0,
	}, e.cfg.AggregationWindow)
}

func (e *Engine) evaluateCertificate(device store.Device, heartbeat *v1.Event, now time.Time, emit func(store.Alert, time.Duration) error) error {
	expires := device.EnrolledAt.AddDate(0, 0, 90)
	if heartbeat != nil {
		if raw := strings.TrimSpace(heartbeat.Attributes["certificate_not_after"]); raw != "" {
			if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
				expires = parsed.UTC()
			}
		}
	}
	remaining := expires.Sub(now)
	if remaining >= e.cfg.CertificateWindow {
		return nil
	}
	severity := "high"
	title := "Client certificate expires soon"
	if remaining <= 0 {
		severity = "critical"
		title = "Client certificate has expired"
	}
	return emit(store.Alert{
		DedupeKey: "certificate_expiry:" + device.ID + ":" + expires.UTC().Format("2006-01-02"),
		Kind:      "client_certificate_expiring", Severity: severity, Title: title,
		Message:  fmt.Sprintf("%s certificate expires at %s", device.Hostname, expires.UTC().Format(time.RFC3339)),
		DeviceID: device.ID, Subject: device.Hostname, Resource: device.IP,
		Evidence: map[string]any{
			"certificate_fingerprint": device.CertificateFingerprint,
			"expires_at":              expires.UTC().Format(time.RFC3339),
			"remaining_seconds":       int64(remaining.Seconds()),
		},
		OccurrenceCount: 0,
	}, e.cfg.AggregationWindow)
}

func (e *Engine) evaluateHeartbeat(ctx context.Context, device store.Device, event v1.Event, now time.Time, emit func(store.Alert, time.Duration) error) error {
	if event.Host.IP != "" && device.IP != "" {
		registered, regErr := netip.ParseAddr(device.IP)
		observed, obsErr := netip.ParseAddr(event.Host.IP)
		if regErr == nil && obsErr == nil && registered.Unmap() != observed.Unmap() {
			if err := emit(store.Alert{
				DedupeKey: "asset_ip_mismatch:" + device.ID + ":" + observed.String(),
				Kind:      "asset_ip_mismatch", Severity: "high", Title: "Asset IP differs from registration",
				Message:  fmt.Sprintf("%s registered as %s but reported %s", device.Hostname, registered, observed),
				DeviceID: device.ID, Subject: device.Hostname, Resource: registered.String(),
				Evidence:        map[string]any{"registered_ip": registered.String(), "observed_ip": observed.String()},
				OccurrenceCount: 0,
			}, e.cfg.JobLookback); err != nil {
				return err
			}
		}
	}
	attrs := event.Attributes
	if usage, ok := e.queueUsage(attrs); ok && usage >= e.cfg.QueueWarning {
		severity := "high"
		if usage >= 100 {
			severity = "critical"
		}
		if err := emit(store.Alert{
			DedupeKey: "client_queue_high:" + device.ID, Kind: "client_queue_high", Severity: severity,
			Title:    "Client offline queue is nearing capacity",
			Message:  fmt.Sprintf("%s queue usage %.1f%% (warning %.1f%%)", device.Hostname, usage, e.cfg.QueueWarning),
			DeviceID: device.ID, Subject: device.Hostname, Resource: device.IP,
			Evidence: map[string]any{
				"usage_percent": usage, "warning_percent": e.cfg.QueueWarning,
				"used_bytes":     intAttr(attrs, "queue_used_bytes", "spool_used_bytes", "spool_bytes"),
				"capacity_bytes": intAttr(attrs, "queue_capacity_bytes", "spool_capacity_bytes", "spool_max_bytes"),
			},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	dropped := intAttr(attrs, "queue_dropped_events", "queue_dropped", "spool_dropped_events", "spool_dropped", "dropped_events")
	if dropped > 0 {
		evidence := map[string]any{
			"dropped_events": dropped,
			"dropped_high":   intAttr(attrs, "spool_dropped_high"),
			"dropped_low":    intAttr(attrs, "spool_dropped_low"),
		}
		for source, target := range map[string]string{
			"dropped_first_at": "oldest_dropped_at", "dropped_last_at": "newest_dropped_at",
			"spool_oldest_dropped_at": "oldest_dropped_at", "spool_newest_dropped_at": "newest_dropped_at",
		} {
			if value := bounded(attrs[source], 128); value != "" {
				evidence[target] = value
			}
		}
		if err := emit(store.Alert{
			DedupeKey: "client_queue_dropped:" + device.ID, Kind: "client_queue_dropped", Severity: "critical",
			Title:    "Client queue dropped events",
			Message:  fmt.Sprintf("%s reported %d dropped events", device.Hostname, dropped),
			DeviceID: device.ID, Subject: device.Hostname, Resource: device.IP,
			Evidence: evidence, OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	corrupt := intAttr(attrs, "spool_corrupt_entries")
	if corrupt > 0 {
		if err := emit(store.Alert{
			DedupeKey: "client_spool_corrupt:" + device.ID, Kind: "client_spool_corrupt", Severity: "critical",
			Title:    "Client spool contains corrupt entries",
			Message:  fmt.Sprintf("%s quarantined %d corrupt encrypted spool entries", device.Hostname, corrupt),
			DeviceID: device.ID, Subject: device.Hostname, Resource: device.IP,
			Evidence: map[string]any{"corrupt_entries": corrupt}, OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) evaluateRemoteSessionEgress(
	ctx context.Context,
	deviceID string,
	now time.Time,
	emit func(store.Alert, time.Duration) error,
) error {
	records, _, err := e.repo.ListEventsPage(ctx, store.EventQuery{
		DeviceID: deviceID, Kind: string(v1.EventKindRemoteEgress), Limit: 500,
	})
	if err != nil {
		return fmt.Errorf("load remote session egress events: %w", err)
	}
	if len(records) == 0 {
		return nil
	}
	cursorKind := "cursor:" + string(v1.EventKindRemoteEgress)
	type cursorState struct {
		LastEventID    string    `json:"last_event_id"`
		LastReceivedAt time.Time `json:"last_received_at"`
	}
	var cursor cursorState
	baseline, err := e.repo.GetRuleBaseline(ctx, deviceID, cursorKind)
	if err == nil {
		if decodeErr := json.Unmarshal([]byte(baseline.Payload), &cursor); decodeErr != nil {
			return fmt.Errorf("decode remote session cursor: %w", decodeErr)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	newRecords := make([]store.EventRecord, 0, len(records))
	for _, record := range records {
		if cursor.LastEventID != "" {
			if record.Event.ID == cursor.LastEventID {
				break
			}
			if !cursor.LastReceivedAt.IsZero() && !record.ReceivedAt.After(cursor.LastReceivedAt) {
				break
			}
		} else if record.ReceivedAt.Before(now.Add(-e.cfg.AggregationWindow)) {
			break
		}
		newRecords = append(newRecords, record)
	}
	if len(newRecords) == 0 {
		return nil
	}
	rules, err := e.repo.ListDestinationRules(ctx)
	if err != nil {
		return fmt.Errorf("load destination rules for remote sessions: %w", err)
	}
	for index := len(newRecords) - 1; index >= 0; index-- {
		record := newRecords[index]
		event := record.Event
		attrs := event.Attributes
		remoteIP := firstNonEmpty(attrs["remote_ip"], attrs["remote_client_ip"], attrs["peer_ip"], attrs["destination_ip"])
		if remoteIP == "" && event.Flow != nil {
			remoteIP = event.Flow.DestinationIP
		}
		remotePort := int(intAttr(attrs, "remote_port", "remote_client_port", "destination_port"))
		if remotePort < 0 || remotePort > 65535 {
			remotePort = 0
		}
		protocol := strings.ToLower(firstNonEmpty(attrs["protocol"], attrs["service"]))
		if protocol == "" {
			protocol = inferRemoteProtocol(remotePort)
		}
		servicePort := int(intAttr(attrs, "local_port", "service_port", "server_port"))
		if servicePort <= 0 {
			servicePort = inferRemoteServicePort(protocol)
		}
		if servicePort < 0 || servicePort > 65535 {
			servicePort = 0
		}
		sessionID := firstNonEmpty(attrs["session_id"], attrs["connection_id"], attrs["socket_inode"], attrs["inode"])
		transferProcess := strings.TrimSpace(attrs["transfer_process"])
		if attrs["file_transfer_confirmed"] != "true" || transferProcess == "" {
			continue
		}
		if v1.EventRemoteTransferDirection(attrs) == v1.TransferDirectionInbound {
			// Client-to-server uploads are explicitly permitted and remain
			// visible as process.exec audit evidence, not return alerts.
			continue
		}
		isSSH := protocol == "ssh"
		fileName := strings.TrimSpace(attrs["file_name"])
		isRDP := protocol == "rdp" && transferProcess == "xrdp-chansrv" &&
			attrs["transfer_direction"] == "server_to_client" && fileName != ""
		if !isSSH && !isRDP {
			continue
		}
		delta := intAttr(attrs, "bytes_out_delta", "bytes_returned_delta", "delta_bytes")
		total := intAttr(attrs, "bytes_out_total", "bytes_returned_total", "bytes_sent")
		if isSSH && delta <= 0 {
			// Byte counts alone describe terminal output or desktop redraw
			// traffic. SSH still requires a confirmed transfer plus bytes.
			continue
		}
		flow := &v1.Flow{DestinationIP: remoteIP, DestinationPort: uint16(servicePort), Protocol: protocol}
		classification := store.ClassifyDestination(flow, rules)
		if isSSH && classification != "external" && delta < e.cfg.RemoteSessionBytes {
			continue
		}
		process := firstNonEmpty(attrs["process"], attrs["executable"])
		if process == "" && event.Process != nil {
			process = event.Process.Executable
		}
		program := firstNonEmpty(attrs["program"], attrs["program_name"])
		if program == "" && process != "" {
			program = filepath.Base(process)
		}
		eventActor := ""
		if event.Actor != nil {
			eventActor = event.Actor.Username
		}
		account := firstNonEmpty(eventActor, attrs["account"], attrs["username"], attrs["peer_username"])
		auditLevel := "file_transfer_confirmed"
		contentVisibility := firstNonEmpty(attrs["content_visibility"])
		if contentVisibility == "" {
			contentVisibility = "unsupported"
		}
		sessionKey := sessionID
		if sessionKey == "" {
			sessionKey = fmt.Sprintf("%s:%d", remoteIP, remotePort)
		}
		severity := "high"
		if isSSH && classification != "external" && delta < e.cfg.RemoteSessionBytes*16 {
			severity = "medium"
		}
		title := "File transfer returned through remote SSH session"
		message := fmt.Sprintf("%s returned data to %s:%d during a transfer confirmed by %s (%s)", formatByteCount(delta), remoteIP, remotePort, transferProcess, classification)
		if isSSH {
			switch {
			case fileName != "":
				if fileSize := intAttr(attrs, "file_size_bytes"); fileSize > 0 {
					message = fmt.Sprintf("Server returned %s (%s) to %s:%d during a transfer confirmed by %s", fileName, formatByteCount(int64(fileSize)), remoteIP, remotePort, transferProcess)
				} else {
					message = fmt.Sprintf("Server returned %s (%s transferred) to %s:%d during a transfer confirmed by %s", fileName, formatByteCount(delta), remoteIP, remotePort, transferProcess)
				}
			case delta > 0:
				message = fmt.Sprintf("Server returned %s to %s:%d during a transfer confirmed by %s", formatByteCount(delta), remoteIP, remotePort, transferProcess)
			}
		}
		evidence := map[string]any{
			"session_id": sessionKey, "protocol": protocol,
			"remote_ip": remoteIP, "remote_port": remotePort, "service_port": servicePort,
			"bytes_out_delta": delta, "bytes_out_total": total,
			"classification": classification, "program_name": program, "process": process,
			"account": account, "audit_level": auditLevel, "content_visibility": contentVisibility,
			"file_transfer_confirmed": true, "transfer_process": transferProcess,
			"threshold_bytes": e.cfg.RemoteSessionBytes, "sample_event_id": event.ID,
		}
		if isRDP {
			title = "File transfer returned through remote RDP session"
			message = fmt.Sprintf("Server returned file %s to RDP client %s:%d during a transfer confirmed by %s", fileName, remoteIP, remotePort, transferProcess)
			delete(evidence, "bytes_out_delta")
			delete(evidence, "bytes_out_total")
			delete(evidence, "threshold_bytes")
			for _, key := range []string{
				"file_name", "source_path", "transfer_direction", "transfer_evidence",
				"remote_computer", "rdp_display", "observed_at",
			} {
				if value := strings.TrimSpace(attrs[key]); value != "" {
					evidence[key] = value
				}
			}
		}
		if isSSH {
			for _, key := range []string{"file_name", "file_names", "file_sizes_bytes", "transfer_args"} {
				if value := strings.TrimSpace(attrs[key]); value != "" {
					evidence[key] = value
				}
			}
			if fileSize := intAttr(attrs, "file_size_bytes"); fileSize > 0 {
				evidence["file_size_bytes"] = fileSize
			}
		}
		if err := emit(store.Alert{
			DedupeKey: "remote_session_egress:" + deviceID + ":" + sessionKey + ":" + remoteIP + ":" + protocol,
			Kind:      "remote_session_egress", Severity: severity, Title: title,
			Message:  message,
			DeviceID: deviceID, Actor: account, Process: process, ProgramName: program,
			DestinationIP: remoteIP, DestinationPort: servicePort, Subject: program, Resource: remoteIP,
			Evidence:        evidence,
			OccurrenceCount: 1,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	next := cursorState{
		LastEventID:    records[0].Event.ID,
		LastReceivedAt: records[0].ReceivedAt.UTC(),
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return e.repo.SaveRuleBaseline(ctx, store.RuleBaseline{
		DeviceID: deviceID, Kind: cursorKind, Payload: string(raw), UpdatedAt: now,
	})
}

func inferRemoteProtocol(port int) string {
	switch {
	case port == 22:
		return "ssh"
	case port == 21:
		return "ftp"
	case port == 3389:
		return "rdp"
	case port >= 5900 && port <= 5999:
		return "vnc"
	default:
		return "tcp"
	}
}

func inferRemoteServicePort(protocol string) int {
	switch protocol {
	case "ssh", "sftp", "scp":
		return 22
	case "ftp":
		return 21
	case "rdp":
		return 3389
	case "vnc":
		return 5900
	default:
		return 0
	}
}

func formatByteCount(value int64) string {
	if value >= 1<<30 {
		return fmt.Sprintf("%.1f GiB", float64(value)/float64(1<<30))
	}
	if value >= 1<<20 {
		return fmt.Sprintf("%.1f MiB", float64(value)/float64(1<<20))
	}
	if value >= 1<<10 {
		return fmt.Sprintf("%.1f KiB", float64(value)/float64(1<<10))
	}
	return fmt.Sprintf("%d bytes", value)
}

func (e *Engine) queueUsage(attrs map[string]string) (float64, bool) {
	for _, key := range []string{"queue_usage_percent", "queue_used_percent", "spool_usage_percent"} {
		if value, ok := floatAttr(attrs, key); ok {
			return math.Max(0, value), true
		}
	}
	used := intAttr(attrs, "queue_used_bytes", "spool_used_bytes", "spool_bytes")
	capacity := intAttr(attrs, "queue_capacity_bytes", "spool_capacity_bytes", "spool_max_bytes")
	if used >= 0 && capacity > 0 {
		return 100 * float64(used) / float64(capacity), true
	}
	return 0, false
}

func (e *Engine) evaluateSudo(ctx context.Context, deviceID string, event v1.Event, now time.Time, emit func(store.Alert, time.Duration) error) error {
	current := event.Attributes
	baseline, err := e.repo.GetRuleBaseline(ctx, deviceID, string(v1.EventKindInventorySudo))
	if errors.Is(err, store.ErrNotFound) {
		return e.saveBaseline(ctx, deviceID, string(v1.EventKindInventorySudo), current, now)
	}
	if err != nil {
		return err
	}
	var previous map[string]string
	if err := json.Unmarshal([]byte(baseline.Payload), &previous); err != nil {
		return fmt.Errorf("decode sudo baseline: %w", err)
	}
	if mapsEqual(previous, current) {
		return nil
	}
	oldPrivileged := unionCSV(previous["uid_zero_accounts"], previous["sudo_members"])
	newPrivileged := unionCSV(current["uid_zero_accounts"], current["sudo_members"])
	added, removed := diffStrings(oldPrivileged, newPrivileged)
	if len(added) > 0 {
		if err := emit(store.Alert{
			DedupeKey: "root_equivalent_added:" + deviceID + ":" + strings.Join(added, ","),
			Kind:      "root_equivalent_added", Severity: "high",
			Title:    "New sudo/root-equivalent account detected",
			Message:  fmt.Sprintf("Accounts added to root-equivalent privileges: %s", strings.Join(added, ", ")),
			DeviceID: deviceID, Actor: firstString(added), Subject: strings.Join(added, ","),
			Evidence:        map[string]any{"added": added, "removed": removed},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	if len(removed) > 0 {
		if err := emit(store.Alert{
			DedupeKey: "sudo_accounts_changed:" + deviceID + ":" + strings.Join(removed, ","),
			Kind:      "sudo_accounts_changed", Severity: "medium",
			Title:    "Sudo/root-equivalent accounts changed",
			Message:  fmt.Sprintf("Accounts removed from root-equivalent privileges: %s", strings.Join(removed, ", ")),
			DeviceID: deviceID, Actor: firstString(removed), Subject: strings.Join(removed, ","),
			Evidence:        map[string]any{"added": added, "removed": removed},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	if previous["sudoers_digest"] != current["sudoers_digest"] || previous["sudoers_files"] != current["sudoers_files"] {
		if err := emit(store.Alert{
			DedupeKey: ruleKey("sudoers_changed", deviceID, current["sudoers_digest"]),
			Kind:      "sudoers_changed", Severity: "high", Title: "Sudoers configuration changed",
			Message:  "The sudoers digest or file count changed",
			DeviceID: deviceID, Subject: "sudoers",
			Evidence: map[string]any{
				"old_digest": previous["sudoers_digest"], "new_digest": current["sudoers_digest"],
				"old_files": previous["sudoers_files"], "new_files": current["sudoers_files"],
			},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	return e.saveBaseline(ctx, deviceID, string(v1.EventKindInventorySudo), current, now)
}

func (e *Engine) evaluateFirewall(ctx context.Context, deviceID string, event v1.Event, now time.Time, emit func(store.Alert, time.Duration) error) error {
	current := event.Attributes
	baseline, err := e.repo.GetRuleBaseline(ctx, deviceID, string(v1.EventKindInventoryFW))
	if errors.Is(err, store.ErrNotFound) {
		return e.saveBaseline(ctx, deviceID, string(v1.EventKindInventoryFW), current, now)
	}
	if err != nil {
		return err
	}
	var previous map[string]string
	if err := json.Unmarshal([]byte(baseline.Payload), &previous); err != nil {
		return fmt.Errorf("decode firewall baseline: %w", err)
	}
	if mapsEqual(previous, current) {
		return nil
	}
	keys := []string{
		"service_active", "zone", "target", "services", "ports", "rich_rule_count",
		"rule_engine", "rule_count", "rule_digest", "listen_ports", "listening_ports",
	}
	changed := make([]string, 0)
	oldValues := make(map[string]string)
	newValues := make(map[string]string)
	for _, key := range keys {
		if previous[key] != current[key] {
			changed = append(changed, key)
			oldValues[key] = bounded(previous[key], maxEvidenceText)
			newValues[key] = bounded(current[key], maxEvidenceText)
		}
	}
	if len(changed) > 0 {
		if err := emit(store.Alert{
			DedupeKey: ruleKey("firewall_changed", deviceID, current["rule_engine"], current["ports"], current["services"], current["rule_count"], current["rich_rule_count"], current["rule_digest"]),
			Kind:      "firewall_changed", Severity: "high", Title: "Host firewall configuration changed",
			Message:  fmt.Sprintf("Changed firewall fields: %s", strings.Join(changed, ", ")),
			DeviceID: deviceID, Subject: "firewall",
			Evidence:        map[string]any{"changed_fields": changed, "previous": oldValues, "current": newValues},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	addedPorts := setDifference(csv(current["ports"]), csv(previous["ports"]))
	if len(addedPorts) > 0 {
		if err := emit(store.Alert{
			DedupeKey: "firewall_port_opened:" + deviceID + ":" + strings.Join(addedPorts, ","),
			Kind:      "firewall_port_opened", Severity: "medium", Title: "Firewall port was opened",
			Message:  fmt.Sprintf("Newly allowed ports: %s", strings.Join(addedPorts, ", ")),
			DeviceID: deviceID, Subject: strings.Join(addedPorts, ","),
			Evidence:        map[string]any{"new_ports": addedPorts},
			OccurrenceCount: 0,
		}, e.cfg.AggregationWindow); err != nil {
			return err
		}
	}
	currentListeners := firstNonEmpty(current["listen_ports"], current["listening_ports"])
	previousListeners := firstNonEmpty(previous["listen_ports"], previous["listening_ports"])
	if currentListeners != "" || previousListeners != "" {
		addedListeners := nonLoopbackListeners(setDifference(csv(currentListeners), csv(previousListeners)))
		if len(addedListeners) > 0 {
			if err := emit(store.Alert{
				DedupeKey: "listening_port_added:" + deviceID + ":" + strings.Join(addedListeners, ","),
				Kind:      "listening_port_added", Severity: "high", Title: "New non-loopback listening port detected",
				Message:  fmt.Sprintf("New non-loopback listeners: %s", strings.Join(addedListeners, ", ")),
				DeviceID: deviceID, Subject: strings.Join(addedListeners, ","),
				Evidence:        map[string]any{"new_listeners": addedListeners},
				OccurrenceCount: 0,
			}, e.cfg.AggregationWindow); err != nil {
				return err
			}
		}
	}
	return e.saveBaseline(ctx, deviceID, string(v1.EventKindInventoryFW), current, now)
}

func (e *Engine) saveBaseline(ctx context.Context, deviceID, kind string, payload map[string]string, now time.Time) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return e.repo.SaveRuleBaseline(ctx, store.RuleBaseline{
		DeviceID: deviceID, Kind: kind, Payload: string(raw), UpdatedAt: now,
	})
}

func (e *Engine) evaluateJobs(ctx context.Context, now time.Time, emit func(store.Alert, time.Duration) error) error {
	if e.repo != nil {
		metrics, err := e.repo.ArchiveMetrics(ctx)
		if err != nil {
			return err
		}
		if metrics.LastRun != nil && !metrics.LastRun.DryRun && metrics.LastRun.Status == "failed" {
			when := metrics.LastRun.StartedAt
			if metrics.LastRun.FinishedAt != nil {
				when = *metrics.LastRun.FinishedAt
			}
			if now.Sub(when) <= e.cfg.JobLookback {
				redactedError := redactErrorText(metrics.LastRun.Error)
				if err := emit(store.Alert{
					DedupeKey: fmt.Sprintf("archive_job_failed:%d", metrics.LastRun.ID),
					Kind:      "archive_job_failed", Severity: "high", Title: "Archive job failed",
					Message:         safeText(redactedError, "Archive run failed"),
					Subject:         fmt.Sprintf("archive-run:%d", metrics.LastRun.ID),
					Evidence:        map[string]any{"run_id": metrics.LastRun.ID, "error": redactedError},
					OccurrenceCount: 0,
				}, e.cfg.JobLookback); err != nil {
					return err
				}
			}
		}
	}
	if e.ops == nil {
		return nil
	}
	runs, err := e.ops.ListScanRuns(ctx, 100)
	if err != nil {
		return err
	}
	for _, run := range runs {
		if run.Status != "failed" {
			continue
		}
		when := run.CreatedAt
		if run.FinishedAt != nil {
			when = *run.FinishedAt
		}
		if now.Sub(when) > e.cfg.JobLookback {
			continue
		}
		redactedError := redactErrorText(run.Error)
		if err := emit(store.Alert{
			DedupeKey: "scan_job_failed:" + run.ID, Kind: "scan_job_failed", Severity: "medium",
			Title: "Network scan failed", Message: safeText(redactedError, "Scan run failed"),
			Subject: run.ScopeCIDR, Resource: "scan-run:" + run.ID,
			Evidence:        map[string]any{"run_id": run.ID, "scope_cidr": run.ScopeCIDR, "error": redactedError},
			OccurrenceCount: 0,
		}, e.cfg.JobLookback); err != nil {
			return err
		}
	}
	jobs, err := e.ops.ListDeployments(ctx, 100)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if job.Status != "failed" {
			continue
		}
		when := job.CreatedAt
		if job.FinishedAt != nil {
			when = *job.FinishedAt
		}
		if now.Sub(when) > e.cfg.JobLookback {
			continue
		}
		kind, severity, title := "deployment_failed", "high", "Agent deployment failed"
		lower := strings.ToLower(job.Error)
		switch {
		case strings.Contains(lower, "host key"):
			kind, title = "host_key_mismatch", "SSH host key did not match"
		case containsAny(lower, "authenticate", "authentication", "permission denied", "sudo password", "passphrase", "credential"):
			kind, severity, title = "admin_credential_failure", "critical", "Deployment credential failed"
		}
		redactedError := redactErrorText(job.Error)
		if err := emit(store.Alert{
			DedupeKey: kind + ":" + job.ID, Kind: kind, Severity: severity, Title: title,
			Message: safeText(redactedError, title), Subject: job.Username, Resource: job.Host,
			Evidence: map[string]any{
				"job_id": job.ID, "host": job.Host, "username": job.Username,
				"phase": job.Phase, "error": redactedError,
			},
			OccurrenceCount: 0,
		}, e.cfg.JobLookback); err != nil {
			return err
		}
	}
	return nil
}

func mapsEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func unionCSV(a, b string) []string {
	return setDifference(append(csv(a), csv(b)...), nil)
}

func diffStrings(oldValues, newValues []string) (added, removed []string) {
	oldSet, newSet := toSet(oldValues), toSet(newValues)
	for value := range newSet {
		if _, ok := oldSet[value]; !ok {
			added = append(added, value)
		}
	}
	for value := range oldSet {
		if _, ok := newSet[value]; !ok {
			removed = append(removed, value)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return truncateStrings(added, maxEvidenceItems), truncateStrings(removed, maxEvidenceItems)
}

func setDifference(values, remove []string) []string {
	blocked := toSet(remove)
	set := make(map[string]struct{})
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := blocked[value]; !ok {
			set[value] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return truncateStrings(out, maxEvidenceItems)
}

func toSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = struct{}{}
		}
	}
	return out
}

func csv(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if item := bounded(strings.TrimSpace(part), 128); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func truncateStrings(values []string, max int) []string {
	if len(values) > max {
		return values[:max]
	}
	return values
}

func intAttr(attrs map[string]string, keys ...string) int64 {
	for _, key := range keys {
		if raw := strings.TrimSpace(attrs[key]); raw != "" {
			if value, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return value
			}
		}
	}
	return 0
}

func floatAttr(attrs map[string]string, keys ...string) (float64, bool) {
	for _, key := range keys {
		if raw := strings.TrimSpace(attrs[key]); raw != "" {
			if value, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(value) && !math.IsInf(value, 0) {
				return value, true
			}
		}
	}
	return 0, false
}

func firstString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func ruleKey(kind string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(kind))
	for _, part := range parts {
		h.Write([]byte{0})
		h.Write([]byte(part))
	}
	return kind + ":" + hex.EncodeToString(h.Sum(nil))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func nonLoopbackListeners(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		lower := strings.ToLower(strings.TrimSpace(value))
		if lower == "" || strings.HasPrefix(lower, "127.") || strings.HasPrefix(lower, "[::1]") ||
			strings.HasPrefix(lower, "::1:") || strings.HasPrefix(lower, "localhost") {
			continue
		}
		out = append(out, lower)
	}
	return out
}

func safeText(value, fallback string) string {
	value = bounded(strings.TrimSpace(value), maxEvidenceText)
	if value == "" {
		return fallback
	}
	return value
}

func redactErrorText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	redacted := strings.Join(v1.RedactArgs([]string{value}), " ")
	redacted = secretWordPattern.ReplaceAllString(redacted, "${1}${2}[REDACTED]")
	return bounded(redacted, maxEvidenceText)
}

var secretWordPattern = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|token|secret|authorization|credential|api[_-]?key)(\s*[:=]\s*|\s+)\S+`)

func bounded(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(value))
	if len(value) > limit {
		value = value[:limit]
		for len(value) > 0 && !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}
