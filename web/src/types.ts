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

export type AlertStatus = "open" | "acknowledged" | "closed";

export type AlertRecord = {
  id: string;
  status: AlertStatus;
  kind?: string;
  severity?: string;
  title?: string;
  summary?: string;
  message?: string;
  device_id?: string;
  hostname?: string;
  account?: string;
  actor?: string;
  process?: string;
  destination?: string;
  destination_ip?: string;
  destination_domain?: string;
  first_seen_at?: string;
  created_at?: string;
  updated_at?: string;
  last_seen_at?: string;
  count?: number;
  occurrence_count?: number;
  last_event_id?: string;
  evidence?: Record<string, unknown>;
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
