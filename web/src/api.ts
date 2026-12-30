import type {
  AccountDirectoryEntry,
  AccountDirectoryQuery,
  AccountDirectoryResponse,
  AlertRecord,
  AlertListResponse,
  AlertQuery,
  AlertStatus,
  AlertStreamResponse,
  ArchiveSegment,
  ArchiveVerification,
  Device,
  DestinationRule,
  DestinationRuleType,
  EnrollmentToken,
  EventRecord,
  FingerprintBundle,
  FingerprintImport,
  GatewayCoverage,
  GatewaySummaryQuery,
  GatewaySummaryResponse,
  OidcStatus,
  ProcessWhitelistEntry,
  DeploymentRecord,
  RetentionStatus,
  RemoteTransferSummary,
  RemoteTransferPage,
  SavedCredential,
  ScanHost,
  ScanPolicy,
  ScanRun,
  ScanScope,
  SessionUser,
  UserWhitelistEntry
} from "./types";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(
  path: string,
  init: RequestInit = {}
): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: "include",
    headers: {
      Accept: "application/json",
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...init.headers
    }
  });

  if (!response.ok) {
    let message = `请求失败（HTTP ${response.status}）`;
    try {
      const body = (await response.json()) as {
        error?: string | { code?: string; message?: string };
        message?: string;
      };
      if (typeof body.error === "string") {
        message = body.error;
      } else {
        message = body.error?.message || body.message || message;
      }
    } catch {
      // The status code remains the reliable fallback.
    }
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

async function requestWithFallback<T>(
  paths: string[],
  init: RequestInit = {}
): Promise<T> {
  let lastError: unknown;
  for (const path of paths) {
    try {
      return await request<T>(path, init);
    } catch (reason) {
      lastError = reason;
      if (!(reason instanceof ApiError) || ![404, 405].includes(reason.status)) {
        throw reason;
      }
    }
  }
  throw lastError;
}

export const api = {
  me: () => request<SessionUser>("/api/v1/me"),

  login: (username: string, password: string) =>
    request<SessionUser>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password })
    }),

  logout: () =>
    request<void>("/api/v1/auth/logout", {
      method: "POST"
    }),

  devices: () => request<Device[] | { devices?: Device[]; items?: Device[] }>("/api/v1/devices"),

  events: (limit = 100, deviceId?: string, kind?: string, scope?: "security" | "operations" | "all") => {
    const query = new URLSearchParams({ limit: String(limit) });
    if (deviceId) query.set("device_id", deviceId);
    if (kind) query.set("kind", kind);
    if (scope) query.set("scope", scope);
    return request<EventRecord[] | { events?: EventRecord[]; items?: EventRecord[] }>(
      `/api/v1/events?${query.toString()}`
    );
  },

  createEnrollmentToken: () =>
    request<EnrollmentToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify({})
    }),

  createGatewayEnrollmentToken: () =>
    request<EnrollmentToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify({ role: "gateway", label: "squid-253" })
    }),

  gatewayCoverage: () => request<GatewayCoverage>("/api/v1/gateway/coverage"),

  gatewaySummaries: (query: GatewaySummaryQuery = {}) => {
    const params = new URLSearchParams();
    if (query.source_device_id) params.set("source_device_id", query.source_device_id);
    if (query.correlation_state) params.set("correlation_state", query.correlation_state);
    if (query.action) params.set("action", query.action);
    if (query.domain?.trim()) params.set("domain", query.domain.trim().toLowerCase());
    if (query.limit) params.set("limit", String(query.limit));
    return request<GatewaySummaryResponse>(
      `/api/v1/gateway/summaries${params.size ? `?${params.toString()}` : ""}`
    );
  },

  oidcStatus: async () => {
    const paths = [
      "/api/v1/auth/oidc/status",
      "/api/v1/auth/oidc-status",
      "/api/v1/auth/config"
    ];
    for (const path of paths) {
      try {
        type RawOidc = Partial<OidcStatus & { loginUrl?: string; configured?: boolean }>;
        const raw = await request<
          RawOidc & { oidc?: RawOidc }
        >(path);
        const value = raw.oidc || raw;
        return {
          enabled: Boolean(value.enabled ?? value.configured),
          login_url: value.login_url || value.loginUrl || ""
        };
      } catch (reason) {
        if (!(reason instanceof ApiError) || reason.status !== 404 || path === paths[paths.length - 1]) {
          throw reason;
        }
      }
    }
    return { enabled: false, login_url: "" };
  },

  whitelist: () =>
    request<DestinationRule[] | { rules?: DestinationRule[]; items?: DestinationRule[] }>(
      "/api/v1/whitelist"
    ),

  createWhitelistRule: (input: {
    type: DestinationRuleType;
    value: string;
    reason: string;
  }) =>
    request<DestinationRule>("/api/v1/whitelist", {
      method: "POST",
      body: JSON.stringify(input)
    }),

  deleteWhitelistRule: (id: string, reason: string) =>
    request<void>(`/api/v1/whitelist/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason })
    }),

  processWhitelist: () =>
    request<
      ProcessWhitelistEntry[] | {
        entries?: ProcessWhitelistEntry[];
        rules?: ProcessWhitelistEntry[];
        items?: ProcessWhitelistEntry[];
      }
    >("/api/v1/process-whitelist"),

  accounts: (input: AccountDirectoryQuery = {}) => {
    const query = new URLSearchParams();
    if (input.source && input.source !== "all") query.set("source", input.source);
    if (input.device_id) query.set("device_id", input.device_id);
    if (input.q?.trim()) query.set("q", input.q.trim());
    if (input.limit) query.set("limit", String(input.limit));
    const suffix = query.toString() ? `?${query.toString()}` : "";
    return request<AccountDirectoryEntry[] | AccountDirectoryResponse>(
      `/api/v1/accounts${suffix}`
    );
  },

  createProcessWhitelistEntry: (input: {
    executable: string;
    label?: string;
    reason: string;
  }) =>
    request<ProcessWhitelistEntry>("/api/v1/process-whitelist", {
      method: "POST",
      body: JSON.stringify(input)
    }),

  deleteProcessWhitelistEntry: (id: string, reason: string) =>
    request<void>(`/api/v1/process-whitelist/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason })
    }),

  userWhitelist: () =>
    request<
      UserWhitelistEntry[] | {
        entries?: UserWhitelistEntry[];
        rules?: UserWhitelistEntry[];
        items?: UserWhitelistEntry[];
      }
    >("/api/v1/user-whitelist"),

  createUserWhitelistEntry: (input: {
    username: string;
    label?: string;
    reason: string;
  }) =>
    request<UserWhitelistEntry>("/api/v1/user-whitelist", {
      method: "POST",
      body: JSON.stringify(input)
    }),

  deleteUserWhitelistEntry: (id: string, reason: string) =>
    request<void>(`/api/v1/user-whitelist/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason })
    }),

  alerts: (
    statusOrQuery: "all" | AlertStatus | AlertQuery = "all",
    limit = 200
  ) => {
    const input: AlertQuery =
      typeof statusOrQuery === "string"
        ? { status: statusOrQuery, limit }
        : statusOrQuery;
    const query = new URLSearchParams();
    query.set("status", input.status || "all");
    query.set("limit", String(input.limit || limit));
    if (input.category) query.set("category", input.category);
    if (input.severity) query.set("severity", input.severity);
    if (input.device_id) query.set("device_id", input.device_id);
    if (input.from) query.set("from", input.from);
    if (input.to) query.set("to", input.to);
    if (input.q?.trim()) query.set("q", input.q.trim());
    if (input.cursor) query.set("cursor", input.cursor);
    return request<AlertListResponse | AlertRecord[]>(
      `/api/v1/alerts?${query.toString()}`
    );
  },

  alertStream: (limit = 200, category = "") => {
    const query = new URLSearchParams({ limit: String(limit) });
    if (category) query.set("category", category);
    return request<AlertStreamResponse>(`/api/v1/alerts/stream?${query.toString()}`);
  },

  remoteTransferSummary: (query: { since?: string; deviceId?: string; risk?: string; search?: string } = {}) => {
    const params = new URLSearchParams();
    if (query.since) params.set("since", query.since);
    if (query.deviceId) params.set("device_id", query.deviceId);
    if (query.risk && query.risk !== "all") params.set("risk", query.risk);
    if (query.search?.trim()) params.set("q", query.search.trim());
    return request<RemoteTransferSummary>(
      `/api/v1/posture/remote-summary${params.size ? `?${params.toString()}` : ""}`
    );
  },

  remoteTransfers: (params: URLSearchParams, signal: AbortSignal) =>
    request<RemoteTransferPage>(`/api/v1/posture/remote-transfers?${params}`, { signal }),

  acknowledgeAlert: (id: string) =>
    request<AlertRecord | void>(
      `/api/v1/alerts/${encodeURIComponent(id)}/ack`,
      { method: "POST" }
    ),

  closeAlert: (id: string) =>
    request<AlertRecord | void>(
      `/api/v1/alerts/${encodeURIComponent(id)}/close`,
      { method: "POST" }
    ),

  fingerprints: () =>
    request<FingerprintBundle[] | { bundles?: FingerprintBundle[]; items?: FingerprintBundle[] }>(
      "/api/v1/fingerprints"
    ),

  importFingerprintBundle: (input: FingerprintImport) =>
    request<FingerprintBundle | { bundle?: FingerprintBundle }>(
      "/api/v1/fingerprints/import",
      {
        method: "POST",
        body: JSON.stringify(input)
      }
    ),

  archiveStatus: () =>
    request<RetentionStatus | { status?: RetentionStatus; retention?: RetentionStatus }>(
      "/api/v1/archive/status"
    ),

  archiveSegments: () =>
    request<{ segments?: ArchiveSegment[] }>("/api/v1/archive/segments?limit=500"),

  verifyArchiveSegment: (id: string) =>
    request<ArchiveSegment>(`/api/v1/archive/${encodeURIComponent(id)}/verify`, {
      method: "POST"
    }),

  verifyArchive: async (): Promise<ArchiveVerification> => {
    const payload = await api.archiveSegments();
    const segments = Array.isArray(payload.segments) ? payload.segments : [];
    const errors: string[] = [];
    let checked = 0;
    for (const segment of segments) {
      try {
        await api.verifyArchiveSegment(segment.id);
        checked += 1;
      } catch (reason) {
        errors.push(
          `${segment.file_name || segment.id}: ${reason instanceof Error ? reason.message : "校验失败"}`
        );
      }
    }
    const checkedAt = new Date().toISOString();
    return {
      verified: errors.length === 0,
      checked,
      failed: errors.length,
      message: errors.length === 0
        ? (segments.length === 0 ? "当前没有可校验的归档段" : "归档完整性校验通过")
        : "部分归档段完整性校验失败",
      checked_at: checkedAt,
      errors
    };
  },

  scanScopes: () =>
    request<string[] | ScanScope[] | ScanPolicy>(
      "/api/v1/scan/scopes"
    ),

  scanRuns: () =>
    request<ScanRun[] | { runs?: ScanRun[]; items?: ScanRun[] }>(
      "/api/v1/scan/runs?limit=100"
    ),

  scanHosts: (runId: string) =>
    request<ScanHost[] | { hosts?: ScanHost[]; items?: ScanHost[] }>(
      `/api/v1/scan/hosts?run_id=${encodeURIComponent(runId)}&limit=1000`
    ),

  startScan: (input: { scope_cidr: string }) =>
    request<ScanRun | { run?: ScanRun }>("/api/v1/scan/runs", {
      method: "POST",
      body: JSON.stringify(input)
    }),

  deployments: () =>
    request<DeploymentRecord[] | { deployments?: DeploymentRecord[]; items?: DeploymentRecord[] }>(
      "/api/v1/deployments?limit=200"
    ),

  startDeployment: (input: {
    host: string;
    port: number;
    username: string;
    auth_type?: "password" | "private_key";
    password?: string;
    private_key?: string;
    passphrase?: string;
    sudo_mode: "nopasswd" | "same_password" | "sudo_password";
    sudo_password?: string;
    host_key_fingerprint: string;
    confirm_host_key: boolean;
    save_credential: boolean;
    label?: string;
    credential_id?: string;
    allow_credential_reuse?: boolean;
    save_reusable?: boolean;
  }) =>
    request<DeploymentRecord | { deployment?: DeploymentRecord }>(
      "/api/v1/deployments",
      {
        method: "POST",
        body: JSON.stringify(input)
      }
    ),

  credentials: () =>
    request<SavedCredential[] | { credentials?: SavedCredential[]; items?: SavedCredential[] }>(
      "/api/v1/credentials"
    ),

  deleteCredential: (id: string, reason: string) =>
    request<void>(`/api/v1/credentials/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ reason })
    }),

  rotateCredential: (
    id: string,
    input: {
      auth_type: "password" | "private_key";
      password?: string;
      private_key?: string;
      passphrase?: string;
      sudo_mode?: "nopasswd" | "same_password" | "sudo_password";
      sudo_password?: string;
      reason: string;
    }
  ) =>
    request<SavedCredential>(`/api/v1/credentials/${encodeURIComponent(id)}/rotate`, {
      method: "POST",
      body: JSON.stringify(input)
    }),

  setCredentialReuse: (id: string, allowed: boolean, reason: string) =>
    request<SavedCredential>(`/api/v1/credentials/${encodeURIComponent(id)}/reuse`, {
      method: "POST",
      body: JSON.stringify({ allowed, reason })
    })
};
