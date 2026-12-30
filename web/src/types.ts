export type SessionUser = {
  username: string;
  display_name?: string;
  role?: string;
};

export type Device = {
  id?: string;
  device_id?: string;
  hostname: string;
  ip?: string;
  os?: string;
  os_version?: string;
  kernel?: string;
  agent_version?: string;
  status?: string;
  online?: boolean;
  enrolled_at?: string;
  last_seen?: string;
  last_seen_at?: string;
  role?: "agent" | "gateway" | string;
  inventory?: Record<string, unknown>;
  inventory_json?: string | Record<string, unknown>;
};

export type EventRecord = {
  event_id?: string;
  id?: string;
  device_id?: string;
  hostname?: string;
  kind?: string;
  collected_at?: string;
  received_at?: string;
  origin?: "argus-agent" | "zabbix" | "kernel" | "human" | "system" | string;
  actor_type?: "human" | "service" | "kernel" | "system" | string;
  security_relevance?: "security" | "audit" | "operations" | string;
  actor?: {
    username?: string;
    uid?: number;
  };
  process?: {
    executable?: string;
    args?: string[];
  };
  flow?: {
    destination_ip?: string;
    domain?: string;
    destination_port?: number;
    via_proxy?: boolean;
  };
  content?: {
    visibility?: string;
    rule_ids?: string[];
    content_type?: string;
    content_class?: string;
    match_count?: number;
    masked_hash?: string;
    fingerprint_key_id?: string;
  };
  content_evidence?: {
    visibility?: string;
    rule_ids?: string[];
    content_type?: string;
    content_class?: string;
    match_count?: number;
    masked_hash?: string;
    fingerprint_key_id?: string;
  };
  attributes?: Record<string, string>;
  attributes_json?: string | Record<string, unknown>;
};

export type InventoryView = {
  os: string;
  kernel: string;
  sudoAccounts: string[];
  firewall: string;
  firewallRules: string[];
  installedPackages: string;
  availableUpdates: string;
  rebootRequired: string;
  mounts: string[];
};

export type EnrollmentToken = {
  token: string;
  expires_at: string;
  role?: "agent" | "gateway" | string;
  install_hint?: string;
};

export type GatewayCorrelationState = "matched" | "unmatched" | "ambiguous";

export type GatewaySummaryRecord = {
  summary_id: string;
  collected_at: string;
  source_ip: string;
  source_port?: number;
  destination_ip?: string;
  destination_domain?: string;
  destination_port: number;
  protocol: string;
  action: "allowed" | "blocked" | string;
  policy_label?: string;
  duration_ms?: number;
  response_bytes?: number;
  gateway_id: string;
  gateway_hostname: string;
  received_at: string;
  source_device_id?: string;
  source_hostname?: string;
  correlation_state: GatewayCorrelationState | string;
  content_visibility: string;
};

export type GatewaySummaryResponse = {
  summaries: GatewaySummaryRecord[];
  count: number;
  generated_at: string;
};

export type GatewaySummaryQuery = {
  source_device_id?: string;
  correlation_state?: Exclude<GatewayCorrelationState, "matched"> | "matched";
  action?: "allowed" | "blocked";
  domain?: string;
  limit?: number;
};

export type GatewayCoverageCounts = {
  summaries: number;
  allowed: number;
  blocked: number;
  matched: number;
  unmatched: number;
  ambiguous: number;
  content_unknown: number;
};

export type GatewayCoverageGateway = Device & {
  online: boolean;
  counts: GatewayCoverageCounts;
  last_summary_at?: string;
};

export type GatewayCoverage = {
  generated_at: string;
  window_hours: number;
  offline_after_seconds: number;
  gateways: GatewayCoverageGateway[];
  totals: GatewayCoverageCounts;
};

export type DestinationRuleType = "ip" | "cidr" | "domain";

export type DestinationRule = {
  id: string;
  type: DestinationRuleType;
  value: string;
  reason: string;
  created_by?: string;
  created_at?: string;
};

export type ProcessWhitelistEntry = {
  id: string;
  executable: string;
  label?: string;
  reason: string;
  enabled?: boolean;
  created_by?: string;
  created_at?: string;
};

export type UserWhitelistEntry = {
  id: string;
  username: string;
  label?: string;
  reason: string;
  enabled?: boolean;
  created_by?: string;
  created_at?: string;
};

export type AccountSource = "local" | "ad" | "nss" | "unknown";

export type AccountDirectoryEntry = {
  device_id: string;
  hostname?: string;
  uid: number;
  username: string;
  account_source: AccountSource;
  first_seen_at: string;
  last_seen_at: string;
};

export type AccountDirectoryQuery = {
  source?: AccountSource | "all";
  device_id?: string;
  q?: string;
  limit?: number;
};

export type AccountDirectoryResponse = {
  accounts?: AccountDirectoryEntry[];
  items?: AccountDirectoryEntry[];
};

export type AlertStatus = "open" | "acknowledged" | "closed";
export type AlertCategory =
  | "egress"
  | "remote_session"
  | "content"
  | "account"
  | "host_config"
  | "client"
  | "operations"
  | "other";

export type AlertSeverity = "critical" | "high" | "medium" | "low" | "info";

export type AlertQuery = {
  status?: "all" | AlertStatus;
  category?: AlertCategory;
  severity?: AlertSeverity;
  device_id?: string;
  from?: string;
  to?: string;
  q?: string;
  limit?: number;
  cursor?: string;
};

export type AlertFacets = {
  categories?: Record<string, number>;
  severities?: Record<string, number>;
  statuses?: Record<string, number>;
  devices?: Record<string, number>;
};

export type AlertRecord = {
  id: string;
  status: AlertStatus;
  kind?: string;
  severity?: AlertSeverity;
  category?: AlertCategory;
  title?: string;
  summary?: string;
  message?: string;
  device_id?: string;
  hostname?: string;
  account?: string;
  actor?: string;
  actor_account_source?: "local" | "ad" | "nss" | "unknown" | "";
  process?: string;
  destination?: string;
  destination_ip?: string;
  destination_ip_info?: {
    ip: string;
    status: "resolved" | "not_found" | "failed";
    country_code?: string;
    country?: string;
    region?: string;
    city?: string;
    timezone?: string;
    asn?: number;
    as_org?: string;
    isp?: string;
    provider?: string;
    queried_at?: string;
  };
  destination_domain?: string;
  destination_port?: number;
  protocol?: string;
  program_name?: string;
  url?: string;
  url_visibility?: string;
  url_source?: string;
  browser?: string;
  pid?: number;
  tab_id?: string;
  window_id?: string;
  page_title?: string;
  first_seen_at?: string;
  created_at?: string;
  updated_at?: string;
  last_seen_at?: string;
  count?: number;
  occurrence_count?: number;
  last_event_id?: string;
  evidence?: Record<string, unknown>;
};

export type AlertStreamItem = {
  id: string;
  kind: string;
  category: string;
  severity: AlertSeverity | string;
  title: string;
  message: string;
  device_id: string;
  hostname: string;
  actor?: string;
  process?: string;
  program_name?: string;
  destination_ip?: string;
  destination_domain?: string;
  destination_port?: number;
  protocol?: string;
  collected_at: string;
  received_at: string;
  evidence?: Record<string, unknown>;
};

export type AlertStreamResponse = {
  items: AlertStreamItem[];
  count: number;
  limit: number;
  generated_at: string;
};

export type RemoteTransferSummary = {
  generated_at: string;
  raw_events: number;
  sessions: number;
  bytes_out_delta: number;
  accounts: number;
  ssh_sessions: number;
  rdp_sessions: number;
  activity: Array<{ at: string; count: number }>;
};

export type AlertListResponse = {
  alerts?: AlertRecord[];
  items?: AlertRecord[];
  has_more?: boolean;
  next_cursor?: string;
  facets?: AlertFacets;
};

export type OidcStatus = {
  enabled: boolean;
  login_url: string;
};

export type ContentFinding = {
  id: string;
  deviceId: string;
  hostname: string;
  collectedAt?: string;
  account?: string;
  process?: string;
  destination?: string;
  contentClass: string;
  ruleIds: string[];
  matchCount: number;
  maskedHash: string;
  visibility: string;
  fingerprintKeyId?: string;
  attributes: Record<string, string>;
};

export type FingerprintBundle = {
  id: string;
  version: string;
  key_id: string;
  sha256: string;
  payload_sha256?: string;
  algorithm?: string;
  signature?: string;
  digest_count?: number;
  status?: string;
  imported_by?: string;
  created_at?: string;
  created_by?: string;
  issued_at?: string;
  imported_at?: string;
};

export type FingerprintImport = {
  version: string;
  key_id: string;
  algorithm: "hmac-sha256-cdc-v1";
  issued_at: string;
  signature: string;
  digests: string[];
};

export type RetentionStatus = {
  online_start?: string;
  online_end?: string;
  archive_start?: string;
  archive_end?: string;
  segments_verified?: number;
  segments_failed?: number;
  last_rollover_at?: string;
  last_verified_at?: string;
  next_run_at?: string;
  dry_run?: boolean;
  failures?: string[];
  online_events?: number;
  archived_events?: number;
  purged_segments?: number;
  unverified_segments?: number;
  last_run?: Record<string, unknown>;
};

export type ArchiveVerification = {
  verified: boolean;
  checked?: number;
  failed?: number;
  message?: string;
  checked_at?: string;
  errors?: string[];
};

export type ArchiveSegment = {
  id: string;
  file_name?: string;
  first_collected_at?: string;
  last_collected_at?: string;
  event_count?: number;
  verified_at?: string;
  purged_at?: string;
};

export type ScanScope = {
  id?: string;
  cidr: string;
  label?: string;
  enabled?: boolean;
  platform?: string;
  exclusions?: string[];
  last_scan_at?: string;
};

export type ScanPolicy = {
  scopes?: Array<string | ScanScope>;
  items?: Array<string | ScanScope>;
  excluded_ips?: string[];
  platform_ip?: string;
  ports?: number[];
  max_hosts?: number;
  rate_per_second?: number;
  connections_per_second?: number;
  hosts_per_second?: number;
};

export type ScanRun = {
  id: string;
  scope_cidr?: string;
  scope_id?: string;
  cidr?: string;
  status: string;
  started_at?: string;
  completed_at?: string;
  finished_at?: string;
  scanned_hosts?: number;
  discovered_hosts?: number;
  reachable_hosts?: number;
  hosts_up?: number;
  total_hosts?: number;
  completed?: number;
  message?: string;
  error?: string;
};

export type ScanHost = {
  id?: string;
  address?: string;
  ip?: string;
  hostname?: string;
  reachable?: boolean;
  status?: string;
  ssh_available?: boolean;
  ssh_open?: boolean;
  ssh_port?: number;
  ports?: number[] | Record<string, boolean | number | string>;
  open_ports?: number[];
  host_key_fingerprint?: string;
  ssh_host_key_fingerprint?: string;
  host_key_algorithm?: string;
  run_id?: string;
  scanned_at?: string;
  observed_at?: string;
  first_seen_at?: string;
  last_seen_at?: string;
};

export type SavedCredential = {
  id: string;
  label?: string;
  host?: string;
  port?: number;
  username?: string;
  ssh_port?: number;
  sudo_mode?: string;
  hostname?: string;
  address?: string;
  auth_type?: string;
  reuse_allowed?: boolean;
  created_at?: string;
  rotated_at?: string;
  last_used_at?: string;
};

export type DeploymentRecord = {
  id: string;
  host?: string;
  port?: number;
  username?: string;
  hostname?: string;
  address?: string;
  ip?: string;
  status: string;
  phase?: string;
  message?: string;
  error?: string;
  ssh_host_key_fingerprint?: string;
  expected_host_key_fingerprint?: string;
  enrollment_token_expires_at?: string;
  credential_id?: string;
  started_at?: string;
  completed_at?: string;
  finished_at?: string;
  created_at?: string;
  updated_at?: string;
};

export type RemoteTransferRow = {
  key: string;
  last_at: string;
  hostname: string;
  account: string;
  protocol: string;
  target: string;
  process: string;
  files: string;
  path: string;
  file_count: number;
  measured: boolean;
  events: number;
  sessions: number;
  bytes: number;
};

export type RemoteTransferPage = { total: number; items: RemoteTransferRow[] };
