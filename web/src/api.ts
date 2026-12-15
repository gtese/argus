import type {
  Device,
  EnrollmentToken,
  EventRecord,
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
    })
};
