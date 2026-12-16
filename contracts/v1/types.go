package v1

import "time"

const SchemaVersion = "1.0"

type EventKind string

const (
	EventKindSessionStart    EventKind = "session.start"
	EventKindSessionEnd      EventKind = "session.end"
	EventKindAuthFailure     EventKind = "auth.failure"
	EventKindSudoExec        EventKind = "sudo.exec"
	EventKindProcessExec     EventKind = "process.exec"
	EventKindProcessExit     EventKind = "process.exit"
	EventKindNetworkConnect  EventKind = "network.connect"
	EventKindBrowserNavigate EventKind = "browser.navigation"
	EventKindRemoteEgress    EventKind = "remote.session.egress"
	EventKindContentMatch    EventKind = "content.match"
	EventKindInventorySudo   EventKind = "inventory.sudo"
	EventKindInventoryFW     EventKind = "inventory.firewall"
	EventKindInventoryPatch  EventKind = "inventory.patch"
	EventKindClientHeartbeat EventKind = "client.heartbeat"
	EventKindClientDegraded  EventKind = "client.degraded"
)

type ClockTrust string

const (
	ClockTrustReliable   ClockTrust = "reliable"
	ClockTrustUnreliable ClockTrust = "unreliable"
)

type Visibility string

const (
	VisibilityKnown       Visibility = "known"
	VisibilityUnknown     Visibility = "unknown"
	VisibilityObserved    Visibility = "observed"
	VisibilityScanned     Visibility = "scanned"
	VisibilityUnsupported Visibility = "unsupported"
	VisibilityDeferred    Visibility = "deferred"
	VisibilityNone        Visibility = "none"

	ContentVisibilityScanned = VisibilityScanned
)

type Host struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
}

type Actor struct {
	UID           uint32 `json:"uid"`
	EUID          uint32 `json:"euid"`
	Username      string `json:"username"`
	AccountSource string `json:"account_source,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
}

type Process struct {
	PID        int      `json:"pid"`
	PPID       int      `json:"ppid"`
	Executable string   `json:"executable"`
	Args       []string `json:"args,omitempty"`
	WorkDir    string   `json:"workdir,omitempty"`
	Cgroup     string   `json:"cgroup,omitempty"`
}

type Flow struct {
	SourceIP          string     `json:"source_ip,omitempty"`
	SourcePort        uint16     `json:"source_port,omitempty"`
	DestinationIP     string     `json:"destination_ip"`
	DestinationPort   uint16     `json:"destination_port"`
	Protocol          string     `json:"protocol"`
	Domain            string     `json:"domain,omitempty"`
	DomainSource      string     `json:"domain_source,omitempty"`
	DomainVisibility  Visibility `json:"domain_visibility"`
	URL               string     `json:"url,omitempty"`
	URLVisibility     Visibility `json:"url_visibility,omitempty"`
	ViaProxy          bool       `json:"via_proxy"`
	BytesOut          uint64     `json:"bytes_out,omitempty"`
	DurationMillis    uint64     `json:"duration_ms,omitempty"`
	WhitelistDecision string     `json:"whitelist_decision,omitempty"`
}

type ContentEvidence struct {
	Visibility  Visibility `json:"visibility"`
	RuleIDs     []string   `json:"rule_ids,omitempty"`
	ContentType string     `json:"content_type,omitempty"`
	MatchCount  int        `json:"match_count,omitempty"`
	MaskedHash  string     `json:"masked_hash,omitempty"`
}

type Event struct {
	ID            string            `json:"event_id"`
	SchemaVersion string            `json:"schema_version"`
	DeviceID      string            `json:"device_id"`
	Sequence      uint64            `json:"sequence"`
	CollectedAt   time.Time         `json:"collected_at"`
	ReceivedAt    *time.Time        `json:"received_at,omitempty"`
	ClockTrust    ClockTrust        `json:"clock_trust"`
	Kind          EventKind         `json:"kind"`
	Host          Host              `json:"host"`
	Actor         *Actor            `json:"actor,omitempty"`
	Process       *Process          `json:"process,omitempty"`
	Flow          *Flow             `json:"flow,omitempty"`
	Content       *ContentEvidence  `json:"content,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`
}

type Batch struct {
	SchemaVersion string  `json:"schema_version"`
	BatchID       string  `json:"batch_id"`
	DeviceID      string  `json:"device_id"`
	PrevChainHash string  `json:"prev_chain_hash"`
	BatchHash     string  `json:"batch_hash"`
	Signature     string  `json:"signature"`
	Events        []Event `json:"events"`
}
