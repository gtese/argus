package store

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	v1 "github.com/gtese/argus/contracts/v1"
)

var (
	telemetryVersionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
	updateStatePattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	allowedUpdateStates     = map[string]struct{}{
		"idle": {}, "checking": {}, "up_to_date": {}, "update_available": {},
		"downloading": {}, "verifying": {}, "installing": {}, "restarting": {},
		"succeeded": {}, "success": {}, "failed": {}, "rolled_back": {},
		"rollback": {}, "disabled": {}, "degraded": {}, "unknown": {},
	}
)

// ApplyReleaseTelemetry folds bounded, agent-signed heartbeat attributes into
// the device release state. It returns an audit record only when a rollback
// transition is observed, avoiding one audit row per ordinary heartbeat.
func ApplyReleaseTelemetry(device *Device, events []v1.Event, now time.Time) *AuditRecord {
	previousState := device.UpdateState
	previousRollbacks := device.RollbackCount
	rollbackTransition := false
	for _, event := range events {
		if event.Kind != v1.EventKindClientHeartbeat || len(event.Attributes) == 0 {
			continue
		}
		attrs := event.Attributes
		if value := strings.TrimSpace(attrs["agent_version"]); telemetryVersionPattern.MatchString(value) {
			device.AgentVersion = value
		}
		if value := strings.ToLower(strings.TrimSpace(attrs["update_state"])); updateStatePattern.MatchString(value) {
			if _, allowed := allowedUpdateStates[value]; allowed {
				device.UpdateState = value
			}
		}
		if value := strings.TrimSpace(attrs["previous_version"]); telemetryVersionPattern.MatchString(value) {
			device.PreviousVersion = value
		}
		target := attrs["update_target_version"]
		if strings.TrimSpace(target) == "" {
			target = attrs["target_version"]
		}
		if value := strings.TrimSpace(target); telemetryVersionPattern.MatchString(value) {
			device.UpdateTargetVersion = value
		}
		if raw := strings.TrimSpace(attrs["rollback_count"]); raw != "" {
			if count, err := strconv.ParseUint(raw, 10, 32); err == nil && count <= 1_000_000 && uint32(count) >= device.RollbackCount {
				device.RollbackCount = uint32(count)
			}
		}
		if raw, ok := attrs["update_error"]; ok {
			device.UpdateError = sanitizeUpdateError(raw)
		}
		checkedRaw := strings.TrimSpace(attrs["last_release_check_at"])
		if checkedRaw == "" {
			checkedRaw = strings.TrimSpace(attrs["release_checked_at"])
		}
		if checkedRaw != "" {
			if checked, err := time.Parse(time.RFC3339Nano, checkedRaw); err == nil && !checked.After(now.Add(5*time.Minute)) {
				utc := checked.UTC()
				device.LastReleaseCheckAt = &utc
			}
		} else if device.UpdateState != "" {
			utc := now.UTC()
			device.LastReleaseCheckAt = &utc
		}
		if (device.UpdateState == "rolled_back" || device.UpdateState == "rollback") &&
			(previousState != "rolled_back" && previousState != "rollback" || device.RollbackCount > previousRollbacks) {
			rollbackTransition = true
		}
		previousState = device.UpdateState
		previousRollbacks = device.RollbackCount
	}
	if !rollbackTransition {
		return nil
	}
	return &AuditRecord{
		Actor: "device:" + device.ID, Action: "release.rollback", Target: device.Hostname,
		Result: "allowed", OccurredAt: now,
		Details: map[string]any{
			"agent_version": device.AgentVersion, "previous_version": device.PreviousVersion,
			"target_version": device.UpdateTargetVersion, "rollback_count": device.RollbackCount,
			"error": device.UpdateError,
		},
	}
}

func sanitizeUpdateError(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, raw)
	cleaned = strings.TrimSpace(cleaned)
	redacted := v1.RedactArgs([]string{cleaned})
	if len(redacted) == 1 && redacted[0] != cleaned {
		cleaned = redacted[0]
	}
	if runes := []rune(cleaned); len(runes) > 320 {
		cleaned = string(runes[:320])
	}
	return cleaned
}
