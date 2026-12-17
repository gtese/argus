package store

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
)

var alertCategoryNames = []string{
	"egress", "remote_session", "content", "account",
	"host_config", "client", "operations", "other",
}

var alertSeverityNames = []string{"critical", "high", "medium", "low", "info"}
var alertCursorUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func AlertCategories() []string {
	return append([]string(nil), alertCategoryNames...)
}

func AlertSeverities() []string {
	return append([]string(nil), alertSeverityNames...)
}

func AlertCategory(kind string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch {
	case kind == "external_destination", kind == "browser_external_navigation":
		return "egress"
	case kind == "remote_session_egress":
		return "remote_session"
	case kind == "content_match", strings.HasPrefix(kind, "content_"):
		return "content"
	case strings.Contains(kind, "sudo"), strings.Contains(kind, "root_"),
		strings.Contains(kind, "account"), strings.Contains(kind, "privilege"):
		return "account"
	case strings.Contains(kind, "firewall"), strings.Contains(kind, "listening"),
		strings.Contains(kind, "host_config"):
		return "host_config"
	case strings.Contains(kind, "client"), strings.Contains(kind, "certificate"),
		strings.Contains(kind, "queue"), strings.Contains(kind, "spool"),
		strings.Contains(kind, "asset_ip"):
		return "client"
	case strings.Contains(kind, "credential"), strings.Contains(kind, "deployment"),
		strings.Contains(kind, "scan"), strings.Contains(kind, "archive"),
		strings.Contains(kind, "backup"), strings.Contains(kind, "release"):
		return "operations"
	default:
		return "other"
	}
}

func IsAlertCategory(value string) bool {
	for _, category := range alertCategoryNames {
		if value == category {
			return true
		}
	}
	return false
}

func IsAlertSeverity(value string) bool {
	for _, severity := range alertSeverityNames {
		if value == severity {
			return true
		}
	}
	return false
}

func severityRank(value string) int {
	switch strings.ToLower(value) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func normalizeAlert(alert Alert) Alert {
	alert.Category = AlertCategory(alert.Kind)
	return alert
}

func alertMatchesFilters(alert Alert, query AlertQuery) bool {
	if query.Status != "" && query.Status != "all" && alert.Status != query.Status {
		return false
	}
	if query.Category != "" && query.Category != "all" && AlertCategory(alert.Kind) != query.Category {
		return false
	}
	if query.Severity != "" && query.Severity != "all" &&
		strings.ToLower(alert.Severity) != query.Severity {
		return false
	}
	if query.DeviceID != "" && alert.DeviceID != query.DeviceID {
		return false
	}
	if query.From != nil && alert.LastSeenAt.Before(*query.From) {
		return false
	}
	if query.To != nil && alert.LastSeenAt.After(*query.To) {
		return false
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		if !alertSearchContains(alert, search) {
			return false
		}
	}
	return true
}

func alertSearchContains(alert Alert, search string) bool {
	fields := []string{
		alert.Title, alert.Message, alert.Actor, alert.Process, alert.ProgramName,
		alert.Subject, alert.Resource, alert.DestinationIP, alert.DestinationDomain,
		alert.URL, alert.Browser, alert.PageTitle, alert.Kind, alert.Category,
	}
	for _, key := range []string{
		"protocol", "session_id", "audit_level", "file_name", "file_names",
		"source_path", "remote_computer", "transfer_process",
	} {
		if value, ok := alert.Evidence[key].(string); ok {
			fields = append(fields, value)
		}
	}
	for _, value := range fields {
		if strings.Contains(strings.ToLower(value), search) {
			return true
		}
	}
	return false
}

func alertBeforeCursor(alert Alert, cursor *alertCursor) bool {
	if cursor == nil {
		return true
	}
	rank := severityRank(alert.Severity)
	if rank != cursor.Rank {
		return rank < cursor.Rank
	}
	if !alert.LastSeenAt.Equal(cursor.LastSeen) {
		return alert.LastSeenAt.Before(cursor.LastSeen)
	}
	return alert.ID < cursor.ID
}

func alertSortLess(left, right Alert) bool {
	leftRank, rightRank := severityRank(left.Severity), severityRank(right.Severity)
	if leftRank != rightRank {
		return leftRank > rightRank
	}
	if !left.LastSeenAt.Equal(right.LastSeenAt) {
		return left.LastSeenAt.After(right.LastSeenAt)
	}
	return left.ID > right.ID
}

type alertCursor struct {
	Rank     int       `json:"rank"`
	LastSeen time.Time `json:"last_seen"`
	ID       string    `json:"id"`
}

func EncodeAlertCursor(alert Alert) (string, error) {
	payload, err := json.Marshal(alertCursor{
		Rank: severityRank(alert.Severity), LastSeen: alert.LastSeenAt, ID: alert.ID,
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func DecodeAlertCursor(value string) (*alertCursor, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("invalid alert cursor")
	}
	var cursor alertCursor
	if err := json.Unmarshal(raw, &cursor); err != nil || !alertCursorUUIDPattern.MatchString(cursor.ID) ||
		cursor.LastSeen.IsZero() || cursor.Rank < 0 || cursor.Rank > 4 {
		return nil, errors.New("invalid alert cursor")
	}
	return &cursor, nil
}

func buildAlertFacets(alerts []Alert) AlertFacets {
	facets := AlertFacets{
		Categories: make(map[string]int),
		Severities: make(map[string]int),
		Statuses:   make(map[string]int),
		Devices:    make([]AlertDeviceFacet, 0),
	}
	deviceCounts := make(map[string]int)
	for _, alert := range alerts {
		category := AlertCategory(alert.Kind)
		facets.Categories[category]++
		severity := strings.ToLower(alert.Severity)
		if severity == "" {
			severity = "info"
		}
		facets.Severities[severity]++
		facets.Statuses[alert.Status]++
		if alert.DeviceID != "" {
			deviceCounts[alert.DeviceID]++
		}
	}
	for category := range facets.Categories {
		if !IsAlertCategory(category) {
			delete(facets.Categories, category)
		}
	}
	for deviceID, count := range deviceCounts {
		facets.Devices = append(facets.Devices, AlertDeviceFacet{DeviceID: deviceID, Count: count})
	}
	sort.Slice(facets.Devices, func(i, j int) bool {
		if facets.Devices[i].Count == facets.Devices[j].Count {
			return facets.Devices[i].DeviceID < facets.Devices[j].DeviceID
		}
		return facets.Devices[i].Count > facets.Devices[j].Count
	})
	return facets
}

// Facets are calculated from all non-status filters. Category and severity
// counts omit their own selected facet so tabs remain populated.
func buildAlertFacetsForQuery(alerts []Alert, query AlertQuery) AlertFacets {
	allWithoutStatus := query
	allWithoutStatus.Status = "all"
	facets := AlertFacets{
		Categories: make(map[string]int), Severities: make(map[string]int),
		Statuses: make(map[string]int), Devices: make([]AlertDeviceFacet, 0),
	}
	deviceCounts := make(map[string]int)
	for _, alert := range alerts {
		statusQuery := allWithoutStatus
		statusQuery.Category, statusQuery.Severity, statusQuery.DeviceID = "", "", ""
		if alertMatchesFilters(alert, statusQuery) {
			facets.Statuses[alert.Status]++
		}
		categoryQuery := allWithoutStatus
		categoryQuery.Category = ""
		if alertMatchesFilters(alert, categoryQuery) {
			facets.Categories[AlertCategory(alert.Kind)]++
		}
		severityQuery := allWithoutStatus
		severityQuery.Severity = ""
		if alertMatchesFilters(alert, severityQuery) {
			severity := strings.ToLower(alert.Severity)
			if severity == "" {
				severity = "info"
			}
			facets.Severities[severity]++
		}
		deviceQuery := allWithoutStatus
		deviceQuery.DeviceID = ""
		if alert.DeviceID != "" && alertMatchesFilters(alert, deviceQuery) {
			deviceCounts[alert.DeviceID]++
		}
		if alertMatchesFilters(alert, allWithoutStatus) {
			facets.Total++
		}
	}
	for deviceID, count := range deviceCounts {
		facets.Devices = append(facets.Devices, AlertDeviceFacet{DeviceID: deviceID, Count: count})
	}
	sort.Slice(facets.Devices, func(i, j int) bool {
		if facets.Devices[i].Count == facets.Devices[j].Count {
			return facets.Devices[i].DeviceID < facets.Devices[j].DeviceID
		}
		return facets.Devices[i].Count > facets.Devices[j].Count
	})
	return facets
}
