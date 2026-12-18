import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AlertStreamPage } from "./AlertStream";

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

const stream = {
  count: 3,
  limit: 200,
  generated_at: "2026-12-18T01:00:03Z",
  items: [
    {
      id: "event-rdp",
      kind: "remote_session_egress",
      category: "remote_session",
      severity: "high",
      title: "File transfer returned through remote RDP session",
      message: "Server returned source.zip through a confirmed RDP transfer",
      device_id: "device-135",
      hostname: "trivm135.tri.local",
      actor: "linyiyao",
      process: "/usr/sbin/xrdp-chansrv",
      program_name: "xrdp-chansrv",
      destination_ip: "172.16.10.253",
      destination_port: 3389,
      collected_at: "2026-12-18T01:00:03Z",
      received_at: "2026-12-18T01:00:03Z",
      evidence: {
        protocol: "rdp",
        file_transfer_confirmed: true,
        transfer_process: "xrdp-chansrv",
        file_name: "source.zip",
        source_path: "/home/linyiyao/桌面/source.zip",
        raw_body: "MUST-NOT-LEAK"
      }
    },
    {
      id: "event-proxy-known",
      kind: "external_destination",
      category: "egress",
      severity: "medium",
      title: "External domain observed through proxy",
      message: "daily-cloudcode-pa.googleapis.com via agy through proxy 172.16.10.253:3129",
      device_id: "device-132",
      hostname: "trivm132.tri.local",
      actor: "wangxinyao",
      process: "/home/wangxinyao/.local/opt/antigravity/agy",
      program_name: "agy",
      destination_ip: "172.16.10.253",
      destination_domain: "daily-cloudcode-pa.googleapis.com",
      destination_port: 3129,
      protocol: "tcp",
      collected_at: "2026-12-18T01:00:02Z",
      received_at: "2026-12-18T01:00:02Z",
      evidence: {
        decision_basis: "observed_only",
        proxy_transport: true,
        domain_source: "proxy_connect",
        gateway_action: "allowed",
        gateway_correlation: "source_ip_time_domain"
      }
    },
    {
      id: "event-proxy-fallback",
      kind: "external_destination",
      category: "egress",
      severity: "medium",
      title: "Proxy connection observed; final domain unresolved",
      message: "agy connected to proxy; gateway observed play.googleapis.com",
      device_id: "device-132",
      hostname: "trivm132.tri.local",
      actor: "wangxinyao",
      program_name: "agy",
      destination_ip: "172.16.10.253",
      destination_port: 3129,
      protocol: "tcp",
      collected_at: "2026-12-18T01:00:01Z",
      received_at: "2026-12-18T01:00:01Z",
      evidence: {
        decision_basis: "observed_only",
        proxy_transport: true,
        proxy_domains: ["play.googleapis.com"],
        gateway_correlation: "source_ip_time_only"
      }
    }
  ]
};

describe("real-time security alert stream", () => {
  beforeEach(() => vi.stubGlobal("fetch", vi.fn()));
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("renders newest raw events and links proxy connections to domains", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation(() => Promise.resolve(response(stream)));
    render(<AlertStreamPage onSignedOut={vi.fn()} />);

    expect(await screen.findByRole("heading", { name: "安全告警流水" })).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/alerts/stream?limit=200");
    expect(screen.getByText("daily-cloudcode-pa.googleapis.com")).toBeInTheDocument();
    expect(screen.getByText("play.googleapis.com · 网关同期")).toBeInTheDocument();
    expect(screen.getByText("连接观测 · 网关已放行")).toBeInTheDocument();
    expect(screen.getByText("连接观测 · 非放行结果")).toBeInTheDocument();
    expect(screen.queryByText(/MUST-NOT-LEAK/)).not.toBeInTheDocument();
  });

  it("expands an occurrence and distinguishes agent observation from gateway decision", async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(response(stream)));
    const user = userEvent.setup();
    render(<AlertStreamPage onSignedOut={vi.fn()} />);
    const domain = await screen.findByText("daily-cloudcode-pa.googleapis.com");
    await user.click(domain.closest(".alert-stream-row") as HTMLElement);

    const detail = screen.getByLabelText("当前告警详细证据");
    expect(within(detail).getByText(/网关按源 IP、时间和域名关联结果为放行/)).toBeInTheDocument();
    expect(within(detail).getByText("daily-cloudcode-pa.googleapis.com")).toBeInTheDocument();
    expect(within(detail).getByText(/"domain_source": "proxy_connect"/)).toBeInTheDocument();
  });

  it("filters rows and allows pausing automatic refresh", async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(response(stream)));
    const user = userEvent.setup();
    render(<AlertStreamPage onSignedOut={vi.fn()} />);
    await screen.findByText("daily-cloudcode-pa.googleapis.com");

    await user.type(screen.getByLabelText("筛选告警流水"), "source.zip");
    expect(screen.getByText(/Server returned source.zip/)).toBeInTheDocument();
    expect(screen.queryByText("daily-cloudcode-pa.googleapis.com")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "暂停刷新" }));
    expect(screen.getByText("实时刷新已暂停")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "继续实时刷新" })).toBeInTheDocument();
  });
});
