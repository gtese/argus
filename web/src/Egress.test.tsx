import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EgressPage } from "./Egress";

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

const coverage = {
  generated_at: "2026-12-17T10:30:00Z",
  window_hours: 24,
  offline_after_seconds: 900,
  gateways: [
    {
      id: "gateway-1",
      hostname: "squid-253.tri.local",
      ip: "172.16.10.253",
      role: "gateway",
      online: true,
      last_seen_at: "2026-12-17T10:29:40Z",
      last_summary_at: "2026-12-17T10:29:30Z",
      counts: {
        summaries: 4, allowed: 3, blocked: 1, matched: 2,
        unmatched: 1, ambiguous: 1, content_unknown: 4
      }
    }
  ],
  totals: {
    summaries: 4, allowed: 3, blocked: 1, matched: 2,
    unmatched: 1, ambiguous: 1, content_unknown: 4
  }
};

const summaries = {
  count: 2,
  generated_at: "2026-12-17T10:30:00Z",
  summaries: [
    {
      summary_id: "summary-1",
      collected_at: "2026-12-17T10:29:00Z",
      source_ip: "172.16.50.135",
      destination_domain: "chatgpt.com",
      destination_ip: "203.0.113.9",
      destination_port: 443,
      protocol: "tcp",
      action: "allowed",
      response_bytes: 8192,
      gateway_id: "gateway-1",
      gateway_hostname: "squid-253.tri.local",
      received_at: "2026-12-17T10:29:01Z",
      source_device_id: "device-1",
      source_hostname: "trivm135.tri.local",
      correlation_state: "matched",
      content_visibility: "unknown",
      url: "https://chatgpt.com/private?token=DO-NOT-RENDER",
      raw_log: "RAW-PROXY-LINE-DO-NOT-RENDER"
    },
    {
      summary_id: "summary-2",
      collected_at: "2026-12-17T10:28:00Z",
      source_ip: "172.16.50.99",
      destination_domain: "blocked.example.com",
      destination_port: 443,
      protocol: "tcp",
      action: "blocked",
      gateway_id: "gateway-1",
      gateway_hostname: "squid-253.tri.local",
      received_at: "2026-12-17T10:28:01Z",
      correlation_state: "unmatched",
      content_visibility: "unknown"
    }
  ]
};

describe("gateway egress coverage console", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("shows safe gateway coverage and never renders URL or raw log fields", async () => {
    vi.mocked(fetch).mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/gateway/coverage") return Promise.resolve(response(coverage));
      if (url.startsWith("/api/v1/gateway/summaries")) return Promise.resolve(response(summaries));
      return Promise.resolve(response({ error: "not found" }, 404));
    });

    render(<EgressPage onSignedOut={vi.fn()} />);

    expect(await screen.findByRole("heading", { name: "网关外发覆盖" })).toBeInTheDocument();
    expect((await screen.findAllByText("squid-253.tri.local")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("trivm135.tri.local").length).toBeGreaterThan(0);
    expect(screen.getAllByText("未知 · 加密隧道").length).toBeGreaterThan(0);
    expect(screen.getByText("8.0 KB")).toHaveAttribute("title", expect.stringContaining("不代表客户端上传量"));
    expect(screen.queryByText(/DO-NOT-RENDER/)).not.toBeInTheDocument();
    expect(screen.queryByText(/RAW-PROXY-LINE/)).not.toBeInTheDocument();
  });

  it("sends bounded filters to the gateway summary API", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/gateway/coverage") return Promise.resolve(response(coverage));
      return Promise.resolve(response(summaries));
    });
    const user = userEvent.setup();
    render(<EgressPage onSignedOut={vi.fn()} />);
    await screen.findByText("trivm135.tri.local");

    await user.selectOptions(screen.getByLabelText("动作筛选"), "blocked");
    await user.selectOptions(screen.getByLabelText("来源关联筛选"), "unmatched");
    await user.type(screen.getByLabelText("目标域名筛选"), "ChatGPT.COM");
    await user.click(screen.getByRole("button", { name: "应用筛选" }));

    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([input]) => String(input));
      expect(urls.some((url) => {
        if (!url.startsWith("/api/v1/gateway/summaries?")) return false;
        const query = new URLSearchParams(url.split("?")[1]);
        return query.get("action") === "blocked" &&
          query.get("correlation_state") === "unmatched" &&
          query.get("domain") === "chatgpt.com" &&
          query.get("limit") === "100";
      })).toBe(true);
    });
  });

  it("creates a role-bound one-time gateway token without browser storage", async () => {
    const fetchMock = vi.mocked(fetch);
    let posted: Record<string, unknown> | null = null;
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/gateway/coverage") return Promise.resolve(response(coverage));
      if (url.startsWith("/api/v1/gateway/summaries")) return Promise.resolve(response(summaries));
      if (url === "/api/v1/enrollment-tokens" && init?.method === "POST") {
        posted = JSON.parse(String(init.body)) as Record<string, unknown>;
        return Promise.resolve(response({
          token: "gateway-one-time-token",
          role: "gateway",
          expires_at: "2026-12-17T11:30:00Z",
          install_hint: "argus-gateway-relay enroll --state-dir /var/lib/argus-gateway-relay"
        }, 201));
      }
      return Promise.resolve(response({ error: "not found" }, 404));
    });
    const user = userEvent.setup();
    render(<EgressPage onSignedOut={vi.fn()} />);
    await screen.findByText("trivm135.tri.local");
    await user.click(screen.getByRole("button", { name: "创建网关令牌" }));

    expect(await screen.findByText("gateway-one-time-token")).toBeInTheDocument();
    expect(posted).toEqual({ role: "gateway", label: "squid-253" });
    expect(screen.getByText("argus-gateway-relay enroll --state-dir /var/lib/argus-gateway-relay")).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    fireEvent.click(screen.getByRole("button", { name: "关闭网关令牌" }));
    expect(screen.queryByText("gateway-one-time-token")).not.toBeInTheDocument();
  });
});
