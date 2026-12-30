package store

import (
	"context"
	"errors"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrTokenUnavailable  = errors.New("enrollment token unavailable")
	ErrBatchConflict     = errors.New("event batch conflict")
	ErrChainMismatch     = errors.New("device chain mismatch")
	ErrConflict          = errors.New("conflict")
	ErrInvalidTransition = errors.New("invalid alert transition")
	ErrInvalidEvidence   = errors.New("invalid content evidence")
	ErrInvalidRole       = errors.New("invalid device role")
)

type LocalAdmin struct {
	Username     string
	PasswordHash string
}

type Session struct {
	TokenHash  string
	Username   string
	AuthMethod string
	Subject    string
	ExpiresAt  time.Time
}

type Device struct {
	ID                     string                       `json:"id"`
	Hostname               string                       `json:"hostname"`
	IP                     string                       `json:"ip"`
	Role                   string                       `json:"role"`
	AgentVersion           string                       `json:"agent_version"`
	UpdateState            string                       `json:"update_state,omitempty"`
	PreviousVersion        string                       `json:"previous_version,omitempty"`
	UpdateTargetVersion    string                       `json:"update_target_version,omitempty"`
	RollbackCount          uint32                       `json:"rollback_count"`
	UpdateError            string                       `json:"update_error,omitempty"`
	LastReleaseCheckAt     *time.Time                   `json:"last_release_check_at,omitempty"`
	PublicKeyPEM           string                       `json:"-"`
	CertificateFingerprint string                       `json:"certificate_fingerprint"`
	EnrolledAt             time.Time                    `json:"enrolled_at"`
	LastSeenAt             *time.Time                   `json:"last_seen_at"`
	Inventory              map[string]map[string]string `json:"inventory,omitempty"`
}

type Account struct {
	DeviceID      string    `json:"device_id"`
	Hostname      string    `json:"hostname,omitempty"`
	UID           uint32    `json:"uid"`
	Username      string    `json:"username"`
	AccountSource string    `json:"account_source"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

const (
	DeviceRoleAgent   = "agent"
	DeviceRoleGateway = "gateway"
)

func NormalizeDeviceRole(role string) (string, bool) {
	switch role {
	case "", DeviceRoleAgent:
		return DeviceRoleAgent, true
	case DeviceRoleGateway:
		return DeviceRoleGateway, true
	default:
		return "", false
	}
}

const (
	AccountSourceLocal   = "local"
	AccountSourceAD      = "ad"
	AccountSourceNSS     = "nss"
	AccountSourceUnknown = "unknown"
)

type AccountQuery struct {
	DeviceID string
	Source   string
	Search   string
	Limit    int
}

const (
	IPIntelStatusResolved = "resolved"
	IPIntelStatusNotFound = "not_found"
	IPIntelStatusFailed   = "failed"
)

// IPIntelligence is a durable, first-query-wins cache of public IP metadata.
// Private and reserved addresses are never sent to the external provider.
type IPIntelligence struct {
	IP          string    `json:"ip"`
	Status      string    `json:"status"`
	CountryCode string    `json:"country_code,omitempty"`
	Country     string    `json:"country,omitempty"`
	Region      string    `json:"region,omitempty"`
	City        string    `json:"city,omitempty"`
	Timezone    string    `json:"timezone,omitempty"`
	ASN         uint32    `json:"asn,omitempty"`
	ASOrg       string    `json:"as_org,omitempty"`
	ISP         string    `json:"isp,omitempty"`
	Provider    string    `json:"provider,omitempty"`
	QueriedAt   time.Time `json:"queried_at"`
}

type EnrollmentToken struct {
	TokenHash string
	Label     string
	Role      string
	CreatedBy string
	ExpiresAt time.Time
	UsedAt    *time.Time
	DeviceID  *string
}

type EventRecord struct {
	Event             v1.Event  `json:"event"`
	ReceivedAt        time.Time `json:"received_at"`
	Classification    string    `json:"-"`
	Internal          bool      `json:"-"`
	Origin            string    `json:"origin,omitempty"`
	ActorType         string    `json:"actor_type,omitempty"`
	SecurityRelevance string    `json:"security_relevance,omitempty"`
}

type EventQuery struct {
	DeviceID        string
	Kind            string
	BeforeAt        time.Time
	BeforeID        string
	Limit           int
	IncludeInternal bool
	Scope           string
	// NetworkAlertCandidates keeps only external connections and proxy
	// connections whose final destination may still be resolved by a gateway
	// correlation. It prevents high-volume internal traffic from starving the
	// alert stream's bounded per-kind reads.
	NetworkAlertCandidates bool
}

type RemoteSummaryQuery struct {
	Since    time.Time
	Until    time.Time
	DeviceID string
	Risk     string
	Search   string
}

type RemoteActivityBucket struct {
	At    time.Time `json:"at"`
	Count int64     `json:"count"`
}

// RemoteTransferSummary is calculated from the complete event set rather than
// the bounded event/alert streams used by the UI. A session may produce many
// one-minute delta samples, so sessions and samples are reported separately.
type RemoteTransferSummary struct {
	GeneratedAt   time.Time              `json:"generated_at"`
	RawEvents     int64                  `json:"raw_events"`
	Sessions      int64                  `json:"sessions"`
	BytesOutDelta int64                  `json:"bytes_out_delta"`
	Accounts      int64                  `json:"accounts"`
	SSHSessions   int64                  `json:"ssh_sessions"`
	RDPSessions   int64                  `json:"rdp_sessions"`
	Activity      []RemoteActivityBucket `json:"activity"`
}

const (
	GatewayCorrelationMatched   = "matched"
	GatewayCorrelationUnmatched = "unmatched"
	GatewayCorrelationAmbiguous = "ambiguous"

	GatewayContentVisibilityUnknown = "unknown"
)

type GatewaySummaryRecord struct {
	v1.GatewaySummary
	GatewayID         string    `json:"gateway_id"`
	GatewayHostname   string    `json:"gateway_hostname"`
	ReceivedAt        time.Time `json:"received_at"`
	SourceDeviceID    string    `json:"source_device_id,omitempty"`
	SourceHostname    string    `json:"source_hostname,omitempty"`
	CorrelationState  string    `json:"correlation_state"`
	ContentVisibility string    `json:"content_visibility"`
}

type GatewaySummaryQuery struct {
	SourceDeviceID   string
	CorrelationState string
	Action           string
	Domain           string
	Limit            int
}

type GatewayCoverageCounts struct {
	Summaries      int64 `json:"summaries"`
	Allowed        int64 `json:"allowed"`
	Blocked        int64 `json:"blocked"`
	Matched        int64 `json:"matched"`
	Unmatched      int64 `json:"unmatched"`
	Ambiguous      int64 `json:"ambiguous"`
	ContentUnknown int64 `json:"content_unknown"`
}

type GatewayCoverageGateway struct {
	Device
	Online        bool                  `json:"online"`
	Counts        GatewayCoverageCounts `json:"counts"`
	LastSummaryAt *time.Time            `json:"last_summary_at,omitempty"`
}

type GatewayCoverage struct {
	GeneratedAt         time.Time                `json:"generated_at"`
	WindowHours         int                      `json:"window_hours"`
	OfflineAfterSeconds int64                    `json:"offline_after_seconds"`
	Gateways            []GatewayCoverageGateway `json:"gateways"`
	Totals              GatewayCoverageCounts    `json:"totals"`
}

type AuditRecord struct {
	Actor      string
	Action     string
	Target     string
	Result     string
	OccurredAt time.Time
	Details    map[string]any
}

type DestinationRule struct {
	ID        string    `json:"id"`
	RuleType  string    `json:"type"`
	Value     string    `json:"value"`
	Label     string    `json:"label"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

type ProcessWhitelistEntry struct {
	ID         string    `json:"id"`
	Executable string    `json:"executable"`
	Label      string    `json:"label"`
	Reason     string    `json:"reason"`
	Enabled    bool      `json:"enabled"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

type ProcessWhitelistDeleteResult struct {
	Entry        ProcessWhitelistEntry
	DeleteReason string
}

type UserWhitelistEntry struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Label     string    `json:"label"`
	Reason    string    `json:"reason"`
	Enabled   bool      `json:"enabled"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

type UserWhitelistDeleteResult struct {
	Entry        UserWhitelistEntry
	DeleteReason string
}

type Alert struct {
	ID                 string          `json:"id"`
	DedupeKey          string          `json:"-"`
	Kind               string          `json:"kind"`
	Category           string          `json:"category"`
	Severity           string          `json:"severity"`
	Status             string          `json:"status"`
	Title              string          `json:"title"`
	Message            string          `json:"message"`
	DeviceID           string          `json:"device_id"`
	Actor              string          `json:"actor"`
	ActorAccountSource string          `json:"actor_account_source,omitempty"`
	Process            string          `json:"process"`
	Subject            string          `json:"subject,omitempty"`
	Resource           string          `json:"resource,omitempty"`
	DestinationIP      string          `json:"destination_ip"`
	DestinationIPInfo  *IPIntelligence `json:"destination_ip_info,omitempty"`
	DestinationDomain  string          `json:"destination_domain"`
	DestinationPort    int             `json:"destination_port,omitempty"`
	ProgramName        string          `json:"program_name,omitempty"`
	URL                string          `json:"url,omitempty"`
	URLVisibility      string          `json:"url_visibility,omitempty"`
	URLSource          string          `json:"url_source,omitempty"`
	Browser            string          `json:"browser,omitempty"`
	PID                int             `json:"pid,omitempty"`
	TabID              string          `json:"tab_id,omitempty"`
	WindowID           string          `json:"window_id,omitempty"`
	PageTitle          string          `json:"page_title,omitempty"`
	Evidence           map[string]any  `json:"evidence,omitempty"`
	FirstSeenAt        time.Time       `json:"first_seen_at"`
	LastSeenAt         time.Time       `json:"last_seen_at"`
	OccurrenceCount    int64           `json:"occurrence_count"`
	LastEventID        string          `json:"last_event_id"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

type AlertQuery struct {
	Status   string
	Category string
	Severity string
	DeviceID string
	From     *time.Time
	To       *time.Time
	Search   string
	Limit    int
	Cursor   string
}

type AlertDeviceFacet struct {
	DeviceID string `json:"device_id"`
	Hostname string `json:"hostname,omitempty"`
	Count    int    `json:"count"`
}

type AlertFacets struct {
	Total      int                `json:"total"`
	Categories map[string]int     `json:"categories"`
	Severities map[string]int     `json:"severities"`
	Statuses   map[string]int     `json:"statuses"`
	Devices    []AlertDeviceFacet `json:"devices"`
}

type AlertPage struct {
	Alerts     []Alert     `json:"alerts"`
	HasMore    bool        `json:"has_more"`
	NextCursor string      `json:"next_cursor,omitempty"`
	Facets     AlertFacets `json:"facets"`
}

type RuleBaseline struct {
	DeviceID  string
	Kind      string
	Payload   string
	UpdatedAt time.Time
}

type AlertTransition struct {
	AlertID    string
	FromStatus string
	ToStatus   string
	Actor      string
	Reason     string
	OccurredAt time.Time
}

type AcceptResult struct {
	Inserted int
	Replayed bool
}

type Store interface {
	Ping(context.Context) error
	EnsureLocalAdmin(context.Context, LocalAdmin) error
	GetLocalAdmin(context.Context, string) (LocalAdmin, error)
	CreateSession(context.Context, Session) error
	GetSession(context.Context, string) (Session, error)
	DeleteSession(context.Context, string) error
	DeleteExpiredSessions(context.Context, time.Time) error
	CreateEnrollmentToken(context.Context, EnrollmentToken) error
	EnrollDevice(context.Context, string, Device, time.Time) (Device, error)
	GetDevice(context.Context, string) (Device, error)
	RenewDeviceCertificate(context.Context, string, string, string, time.Time) (Device, error)
	ListDevices(context.Context) ([]Device, error)
	DeleteDevice(context.Context, string) error
	DeleteUnobservedEnrollment(context.Context, string) error
	UpsertAccounts(context.Context, string, []*v1.Actor, time.Time) error
	ListAccounts(context.Context, AccountQuery) ([]Account, error)
	ListIPIntelligence(context.Context, []string) ([]IPIntelligence, error)
	SaveIPIntelligence(context.Context, IPIntelligence) error
	AcceptBatch(context.Context, string, v1.Batch, time.Time) (AcceptResult, error)
	AcceptGatewayBatch(context.Context, string, v1.GatewayBatch, time.Time) (AcceptResult, error)
	TouchGateway(context.Context, string, time.Time) error
	ListGatewaySummaries(context.Context, GatewaySummaryQuery) ([]GatewaySummaryRecord, error)
	GatewayCoverage(context.Context, time.Time, time.Duration) (GatewayCoverage, error)
	ListEvents(context.Context, string, int) ([]EventRecord, error)
	ListEventsPage(context.Context, EventQuery) ([]EventRecord, bool, error)
	SummarizeRemoteTransfers(context.Context, RemoteSummaryQuery) (RemoteTransferSummary, error)
	ListRemoteTransfers(context.Context, RemoteListQuery) (RemotePage, error)
	WriteAudit(context.Context, AuditRecord) error
	ListDestinationRules(context.Context) ([]DestinationRule, error)
	CreateDestinationRule(context.Context, DestinationRule) (DestinationRule, error)
	DeleteDestinationRule(context.Context, string, string, string, time.Time) (DestinationRule, error)
	ListProcessWhitelist(context.Context) ([]ProcessWhitelistEntry, error)
	CreateProcessWhitelist(context.Context, ProcessWhitelistEntry) (ProcessWhitelistEntry, error)
	DeleteProcessWhitelist(context.Context, string, string, string, time.Time) (ProcessWhitelistDeleteResult, error)
	ListUserWhitelist(context.Context) ([]UserWhitelistEntry, error)
	CreateUserWhitelist(context.Context, UserWhitelistEntry) (UserWhitelistEntry, error)
	DeleteUserWhitelist(context.Context, string, string, string, time.Time) (UserWhitelistDeleteResult, error)
	ListAlerts(context.Context, string, int) ([]Alert, error)
	ListAlertsPage(context.Context, AlertQuery) (AlertPage, error)
	UpsertAlert(context.Context, Alert, time.Time, time.Duration) (Alert, error)
	GetRuleBaseline(context.Context, string, string) (RuleBaseline, error)
	SaveRuleBaseline(context.Context, RuleBaseline) error
	AcknowledgeAlert(context.Context, string, string, string, time.Time) (Alert, error)
	CloseAlert(context.Context, string, string, string, time.Time) (Alert, error)
}
