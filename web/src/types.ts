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
