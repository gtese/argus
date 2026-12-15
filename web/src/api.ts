import type {
  AlertRecord,
  AlertStatus,
  ArchiveVerification,
  Device,
  DestinationRule,
  DestinationRuleType,
  EnrollmentToken,
  EventRecord,
  FingerprintBundle,
  FingerprintImport,
  OidcStatus,
  RetentionStatus,
  SessionUser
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

  events: (limit = 100, deviceId?: string) => {
    const query = new URLSearchParams({ limit: String(limit) });
    if (deviceId) query.set("device_id", deviceId);
    return request<EventRecord[] | { events?: EventRecord[]; items?: EventRecord[] }>(
      `/api/v1/events?${query.toString()}`
    );
  },

  createEnrollmentToken: () =>
    request<EnrollmentToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify({})
    }),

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

  alerts: (status: "all" | AlertStatus = "all", limit = 200) => {
    const query = new URLSearchParams({ status, limit: String(limit) });
    return request<AlertRecord[] | { alerts?: AlertRecord[]; items?: AlertRecord[] }>(
      `/api/v1/alerts?${query.toString()}`
    );
  },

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
    requestWithFallback<FingerprintBundle[] | { bundles?: FingerprintBundle[]; items?: FingerprintBundle[] }>([
      "/api/v1/fingerprints",
      "/api/v1/fingerprints/bundles",
      "/api/v1/fingerprint-bundles"
    ]),

  importFingerprintBundle: (input: FingerprintImport) =>
    requestWithFallback<FingerprintBundle | { bundle?: FingerprintBundle }>(
      [
        "/api/v1/fingerprints/import",
        "/api/v1/fingerprints/bundles/import",
        "/api/v1/fingerprint-bundles/import"
      ],
      {
        method: "POST",
        body: JSON.stringify(input)
      }
    ),

  archiveStatus: () =>
    requestWithFallback<RetentionStatus | { status?: RetentionStatus; retention?: RetentionStatus }>([
      "/api/v1/archives/status",
      "/api/v1/archive/status",
      "/api/v1/retention/status",
      "/api/v1/retention/archive"
    ]),

  verifyArchive: () =>
    requestWithFallback<ArchiveVerification>(
      [
        "/api/v1/archives/verify",
        "/api/v1/archive/verify",
        "/api/v1/retention/verify"
      ],
      { method: "POST" }
    )
};
