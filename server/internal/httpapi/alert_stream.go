package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/store"
)

const alertStreamLimit = 200
const alertStreamSourceLimit = 500

var alertStreamKinds = []v1.EventKind{
	v1.EventKindNetworkConnect,
	v1.EventKindContentMatch,
	v1.EventKindRemoteEgress,
	v1.EventKindBrowserNavigate,
	v1.EventKindClientDegraded,
}

type alertStreamItem struct {
	ID                string         `json:"id"`
	Kind              string         `json:"kind"`
	Category          string         `json:"category"`
	Severity          string         `json:"severity"`
	Title             string         `json:"title"`
	Message           string         `json:"message"`
	DeviceID          string         `json:"device_id"`
	Hostname          string         `json:"hostname"`
	Actor             string         `json:"actor"`
	Process           string         `json:"process"`
	ProgramName       string         `json:"program_name,omitempty"`
	DestinationIP     string         `json:"destination_ip,omitempty"`
	DestinationDomain string         `json:"destination_domain,omitempty"`
	DestinationPort   int            `json:"destination_port,omitempty"`
	Protocol          string         `json:"protocol,omitempty"`
	CollectedAt       time.Time      `json:"collected_at"`
	ReceivedAt        time.Time      `json:"received_at"`
	Evidence          map[string]any `json:"evidence,omitempty"`
}

func (s *server) alertStream(w http.ResponseWriter, r *http.Request, _ string) {
	records, err := s.alertStreamRecords(r.Context(), r.URL.Query().Get("category"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load alert stream")
		return
	}
	whitelistEntries, err := s.Store.ListProcessWhitelist(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load process whitelist")
		return
	}
	processWhitelist := store.ProcessWhitelistSet(whitelistEntries)
	userWhitelistEntries, err := s.Store.ListUserWhitelist(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load user whitelist")
		return
	}
	userWhitelist := store.UserWhitelistSet(userWhitelistEntries)
	destinationRules, err := s.Store.ListDestinationRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load destination whitelist")
		return
	}
	var gatewaySummaries []store.GatewaySummaryRecord
	for _, record := range records {
		if record.Event.Kind == v1.EventKindNetworkConnect && record.Event.Flow != nil &&
			record.Event.Flow.ViaProxy {
			gatewaySummaries, _ = s.Store.ListGatewaySummaries(r.Context(), store.GatewaySummaryQuery{Limit: 200})
			break
		}
	}
	items := make([]alertStreamItem, 0, alertStreamLimit)
	for _, record := range records {
		item, ok := s.streamItem(record, gatewaySummaries, processWhitelist, userWhitelist, destinationRules)
		if !ok {
			continue
		}
		items = append(items, item)
		if len(items) == alertStreamLimit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "count": len(items), "limit": alertStreamLimit,
		"generated_at": s.Now().UTC(),
	})
}

func (s *server) alertStreamRecords(ctx context.Context, category string) ([]store.EventRecord, error) {
	kinds := alertStreamKinds
	if strings.EqualFold(strings.TrimSpace(category), "remote_session") {
		kinds = []v1.EventKind{v1.EventKindRemoteEgress}
	}
	records := make([]store.EventRecord, 0, len(kinds)*alertStreamSourceLimit)
	for _, kind := range kinds {
		query := store.EventQuery{
			Scope: "security", Kind: string(kind), Limit: alertStreamSourceLimit,
			NetworkAlertCandidates: kind == v1.EventKindNetworkConnect,
		}
		found, _, err := s.Store.ListEventsPage(ctx, query)
		if err != nil {
			return nil, err
		}
		records = append(records, found...)
	}
	sort.Slice(records, func(i, j int) bool {
		left, right := records[i].Event, records[j].Event
		if !left.CollectedAt.Equal(right.CollectedAt) {
			return left.CollectedAt.After(right.CollectedAt)
		}
		return left.ID > right.ID
	})
	return records, nil
}

func (s *server) streamItem(record store.EventRecord, gateways []store.GatewaySummaryRecord, processWhitelist map[string]struct{}, userWhitelist map[string]struct{}, destinationRules []store.DestinationRule) (alertStreamItem, bool) {
	event := record.Event
	actor, process := "", ""
	if event.Actor != nil {
		actor = event.Actor.Username
	}
	if event.Process != nil {
		process = event.Process.Executable
	}
	program := ""
	if process != "" {
		program = filepath.Base(process)
	}
	if event.Attributes != nil && event.Attributes["program_name"] != "" {
		program = event.Attributes["program_name"]
	}
	item := alertStreamItem{
		ID: event.ID, DeviceID: event.DeviceID, Hostname: event.Host.Hostname,
		Actor: actor, Process: process, ProgramName: program,
		CollectedAt: event.CollectedAt, ReceivedAt: record.ReceivedAt,
		Evidence: make(map[string]any),
	}
	if event.Flow != nil {
		item.DestinationIP = event.Flow.DestinationIP
		item.DestinationDomain = event.Flow.Domain
		item.DestinationPort = int(event.Flow.DestinationPort)
		item.Protocol = event.Flow.Protocol
	}
	switch event.Kind {
	case v1.EventKindNetworkConnect:
		if event.Flow != nil && event.Flow.Protocol == "tcp" &&
			event.Attributes["socket_state"] == "02" {
			// Legacy SYN_SENT observations are failed/incomplete attempts,
			// not established network connections.
			return alertStreamItem{}, false
		}
		if event.Flow != nil && store.ClassifyDestination(event.Flow, destinationRules) == "internal" {
			return alertStreamItem{}, false
		}
		if event.Process != nil {
			if _, suppressed := processWhitelist[event.Process.Executable]; suppressed {
				return alertStreamItem{}, false
			}
		}
		if event.Actor != nil && store.UserAlertSuppressed(event.Actor.Username, userWhitelist) {
			return alertStreamItem{}, false
		}
		if record.Classification != "external" && event.Flow != nil && !event.Flow.ViaProxy {
			return alertStreamItem{}, false
		}
		item.Kind, item.Category = "external_destination", "egress"
		item.Severity = "high"
		item.Title = "External destination observed"
		item.Message = fmt.Sprintf("%s:%d accessed by %s", firstNonEmpty(item.DestinationDomain, item.DestinationIP), item.DestinationPort, firstNonEmpty(program, "process"))
		item.Evidence["decision_basis"] = "observed_only"
		if event.Attributes != nil {
			for _, key := range []string{"socket_state", "connection_confirmed", "source"} {
				if value := event.Attributes[key]; value != "" {
					item.Evidence[key] = value
				}
			}
		}
		if event.Flow != nil && event.Flow.ViaProxy {
			item.Severity = "medium"
			item.Evidence["proxy_transport"] = true
			item.Evidence["domain_source"] = event.Flow.DomainSource
			if item.DestinationDomain != "" {
				item.Title = "External domain observed through proxy"
				item.Message = fmt.Sprintf("%s via %s through proxy %s:%d", item.DestinationDomain, firstNonEmpty(program, "process"), item.DestinationIP, item.DestinationPort)
				if action := gatewayActionNear(event, item.DestinationDomain, gateways); action != "" {
					item.Evidence["gateway_action"] = action
					item.Evidence["gateway_correlation"] = "source_ip_time_domain"
					item.Message += " · gateway " + action
				}
			} else {
				item.Title = "Proxy connection observed; final domain unresolved"
				item.Message = fmt.Sprintf("%s connected to proxy %s:%d; waiting for CONNECT/SNI evidence", firstNonEmpty(program, "process"), item.DestinationIP, item.DestinationPort)
				if domains := gatewayDomainsNear(event, gateways); len(domains) > 0 {
					externalDomains := make([]string, 0, len(domains))
					for _, domain := range domains {
						if store.ClassifyDestination(&v1.Flow{
							ViaProxy: true, Domain: domain,
						}, destinationRules) != "internal" {
							externalDomains = append(externalDomains, domain)
						}
					}
					if len(externalDomains) == 0 {
						return alertStreamItem{}, false
					}
					domains = externalDomains
					item.Evidence["proxy_domains"] = domains
					item.Evidence["gateway_correlation"] = "source_ip_time_only"
					item.Message += " · gateway observed " + strings.Join(domains, ", ")
				}
			}
		}
	case v1.EventKindContentMatch:
		if event.Content == nil {
			return alertStreamItem{}, false
		}
		if event.Flow != nil && store.ClassifyDestination(event.Flow, destinationRules) == "internal" {
			return alertStreamItem{}, false
		}
		item.Kind, item.Category = "content_match", "content"
		item.Severity = streamContentSeverity(event.Content.ContentType)
		item.Title = "Sensitive outbound content detected"
		item.Message = fmt.Sprintf("%s matched by %s in %s", event.Content.ContentType, firstNonEmpty(program, "process"), firstNonEmpty(item.DestinationDomain, item.DestinationIP))
		item.Evidence["content_type"] = event.Content.ContentType
		item.Evidence["rule_ids"] = event.Content.RuleIDs
		item.Evidence["match_count"] = event.Content.MatchCount
		item.Evidence["masked_hash"] = event.Content.MaskedHash
		item.Evidence["content_visibility"] = string(event.Content.Visibility)
	case v1.EventKindRemoteEgress:
		if event.Attributes["file_transfer_confirmed"] != "true" {
			return alertStreamItem{}, false
		}
		if v1.EventRemoteTransferDirection(event.Attributes) == v1.TransferDirectionInbound {
			return alertStreamItem{}, false
		}
		item.Kind, item.Category, item.Severity = "remote_session_egress", "remote_session", "high"
		if protocol := event.Attributes["protocol"]; protocol != "" {
			item.Protocol = protocol
		}
		if event.Attributes["protocol"] == "rdp" {
			item.Title = "File transfer returned through remote RDP session"
			item.Message = fmt.Sprintf("Server returned %s to %s during an RDP transfer confirmed by xrdp-chansrv", event.Attributes["file_name"], firstNonEmpty(event.Attributes["remote_computer"], event.Attributes["remote_ip"]))
		} else {
			item.Title = "File transfer returned through remote SSH session"
			protocol := firstNonEmpty(event.Attributes["protocol"], "remote")
			fileName := strings.TrimSpace(event.Attributes["file_name"])
			if fileName == "" && event.Attributes["file_names"] != "" {
				names := strings.Split(event.Attributes["file_names"], "|")
				cleanNames := make([]string, 0, len(names))
				for _, name := range names {
					if name = strings.TrimSpace(name); name != "" {
						cleanNames = append(cleanNames, name)
					}
				}
				fileName = strings.Join(cleanNames, ", ")
			}
			transferBytes := uint64(0)
			if value := event.Attributes["bytes_out_delta"]; value != "" {
				transferBytes, _ = strconv.ParseUint(value, 10, 64)
			}
			fileSize := uint64(0)
			if value := event.Attributes["file_size_bytes"]; value != "" {
				fileSize, _ = strconv.ParseUint(value, 10, 64)
			}
			target := item.DestinationIP
			if item.DestinationPort > 0 {
				target = fmt.Sprintf("%s:%d", target, item.DestinationPort)
			}
			switch {
			case fileName != "" && fileSize > 0:
				item.Message = fmt.Sprintf("Server returned %s (%s) to %s via %s; transfer confirmed by %s", fileName, formatStreamBytes(fileSize), target, protocol, event.Attributes["transfer_process"])
			case fileName != "" && transferBytes > 0:
				item.Message = fmt.Sprintf("Server returned %s (%s transferred) to %s via %s; transfer confirmed by %s", fileName, formatStreamBytes(transferBytes), target, protocol, event.Attributes["transfer_process"])
			case fileName != "":
				item.Message = fmt.Sprintf("Server returned %s to %s via %s; transfer confirmed by %s", fileName, target, protocol, event.Attributes["transfer_process"])
			case transferBytes > 0:
				item.Message = fmt.Sprintf("Server returned %s to %s via %s; transfer confirmed by %s", formatStreamBytes(transferBytes), target, protocol, event.Attributes["transfer_process"])
			default:
				item.Message = fmt.Sprintf("%s transfer confirmed by %s", protocol, event.Attributes["transfer_process"])
			}
		}
		for key, value := range event.Attributes {
			item.Evidence[key] = value
		}
	case v1.EventKindBrowserNavigate:
		if event.Flow != nil && store.ClassifyDestination(event.Flow, destinationRules) == "internal" {
			return alertStreamItem{}, false
		}
		if record.Classification != "external" {
			return alertStreamItem{}, false
		}
		item.Kind, item.Category, item.Severity = "browser_external_navigation", "egress", "medium"
		item.Title = "External browser navigation observed"
		url := ""
		if event.Flow != nil {
			url = event.Flow.URL
		}
		item.Message = firstNonEmpty(item.DestinationDomain, url, "External page opened")
		if event.Flow != nil {
			item.Evidence["url"] = event.Flow.URL
			item.Evidence["content_visibility"] = string(event.Flow.URLVisibility)
		}
	case v1.EventKindClientDegraded:
		item.Kind, item.Category, item.Severity = "client_degraded", "client", "medium"
		item.Title = "Client collection coverage degraded"
		item.Message = firstNonEmpty(event.Attributes["reasons"], "One or more collectors are unavailable")
		for key, value := range event.Attributes {
			item.Evidence[key] = value
		}
	default:
		return alertStreamItem{}, false
	}
	item.Evidence["event_id"] = event.ID
	item.Evidence["collected_at"] = event.CollectedAt.UTC().Format(time.RFC3339Nano)
	if event.Flow != nil {
		item.Evidence["destination_ip"] = event.Flow.DestinationIP
		item.Evidence["destination_domain"] = event.Flow.Domain
		item.Evidence["destination_port"] = event.Flow.DestinationPort
		if event.Kind != v1.EventKindRemoteEgress || event.Attributes["protocol"] == "" {
			item.Evidence["protocol"] = event.Flow.Protocol
		}
	}
	return item, true
}

func formatStreamBytes(value uint64) string {
	if value < 1024 {
		return fmt.Sprintf("%d B", value)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	number := float64(value)
	unit := 0
	for number >= 1024 && unit < len(units) {
		number /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", value)
	}
	return fmt.Sprintf("%.1f %s", number, units[unit-1])
}

func gatewayDomainsNear(event v1.Event, summaries []store.GatewaySummaryRecord) []string {
	type candidate struct {
		domain string
		delta  time.Duration
	}
	var candidates []candidate
	for _, summary := range summaries {
		if summary.SourceDeviceID != event.DeviceID || summary.DestinationDomain == "" {
			continue
		}
		if delta, ok := gatewayObservationDistance(summary, event.CollectedAt); ok {
			candidates = append(candidates, candidate{domain: summary.DestinationDomain, delta: delta})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].delta == candidates[j].delta {
			return candidates[i].domain < candidates[j].domain
		}
		return candidates[i].delta < candidates[j].delta
	})
	seen := make(map[string]struct{})
	domains := make([]string, 0, 4)
	for _, item := range candidates {
		if len(domains) > 0 && item.delta != candidates[0].delta {
			break
		}
		if _, exists := seen[item.domain]; exists {
			continue
		}
		seen[item.domain] = struct{}{}
		domains = append(domains, item.domain)
		if len(domains) == 4 {
			break
		}
	}
	return domains
}

func gatewayActionNear(event v1.Event, domain string, summaries []store.GatewaySummaryRecord) string {
	var best *store.GatewaySummaryRecord
	var bestDelta time.Duration
	for index := range summaries {
		summary := &summaries[index]
		if summary.SourceDeviceID != event.DeviceID || summary.DestinationDomain != domain {
			continue
		}
		delta, ok := gatewayObservationDistance(*summary, event.CollectedAt)
		if ok && (best == nil || delta < bestDelta) {
			best, bestDelta = summary, delta
		}
	}
	if best == nil {
		return ""
	}
	return best.Action
}

// Squid emits a summary when a tunnel finishes, while the agent records the
// TCP connect time. Duration lets the stream correlate against the active
// request interval rather than requiring both timestamps to be adjacent.
func gatewayObservationDistance(summary store.GatewaySummaryRecord, observedAt time.Time) (time.Duration, bool) {
	end := summary.CollectedAt
	start := end
	if summary.DurationMillis != nil && *summary.DurationMillis > 0 {
		start = end.Add(-time.Duration(*summary.DurationMillis) * time.Millisecond)
	}
	if observedAt.Before(start.Add(-time.Second)) || observedAt.After(end.Add(time.Second)) {
		return 0, false
	}
	if observedAt.Before(start) {
		return start.Sub(observedAt), true
	}
	if observedAt.After(end) {
		return observedAt.Sub(end), true
	}
	return 0, true
}

func streamContentSeverity(contentType string) string {
	switch strings.ToLower(contentType) {
	case "credential", "credentials", "password", "api_key", "token", "private_key":
		return "critical"
	default:
		return "high"
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
