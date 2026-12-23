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

    expect(await screen.findByRole("heading", { name: "安全告警" })).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/alerts/stream?limit=200");
    expect(screen.getByText("daily-cloudcode-pa.googleapis.com")).toBeInTheDocument();
    expect(screen.getByText("play.googleapis.com · 网关同期")).toBeInTheDocument();
    expect(screen.getByText("连接观测 · 网关已放行")).toBeInTheDocument();
    expect(screen.getByText("连接观测 · 非放行结果")).toBeInTheDocument();
    expect(screen.queryByText(/MUST-NOT-LEAK/)).not.toBeInTheDocument();
  });

  it("requests the dedicated remote-return stream without offering a misleading whitelist action", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation(() => Promise.resolve(response({ ...stream, count: 1, items: [stream.items[0]] })));
    const user = userEvent.setup();
    render(
      <AlertStreamPage
        category="remote_session"
        emptyText="当前没有确认的远程文件回传事件。"
        heading="回传告警"
        onSignedOut={vi.fn()}
      />
    );

    expect(await screen.findByRole("heading", { name: "回传告警" })).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/alerts/stream?limit=200&category=remote_session");
    await user.click(await screen.findByText("Server returned source.zip through a confirmed RDP transfer"));
    const detail = screen.getByRole("dialog", { name: "告警详细信息" });
    expect(within(detail).getByText("回传告警说明")).toBeInTheDocument();
    expect(within(detail).queryByText("快速加入白名单")).not.toBeInTheDocument();
  });

  it("shows SSH return file name, exact file size and transferred bytes", async () => {
    const sshReturn = {
      ...stream.items[0],
      id: "event-ssh-return",
      title: "File transfer returned through remote SSH session",
      message: "Server returned report.txt (7.7 KiB) to 172.16.10.253:58854 via ssh; transfer confirmed by sftp-server",
      process: "/usr/sbin/sshd",
      program_name: "sshd",
      destination_ip: "172.16.10.253",
      destination_port: 58854,
      evidence: {
        protocol: "ssh",
        file_transfer_confirmed: true,
        transfer_process: "sftp-server",
        file_name: "report.txt",
        file_size_bytes: "7873",
        bytes_out_delta: "8120",
        transfer_args: `["/usr/bin/tar","-C","/data/my project","-cf","-","rtl"]`
      }
    };
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(response({ ...stream, count: 1, items: [sshReturn] })));
    const user = userEvent.setup();
    render(<AlertStreamPage category="remote_session" heading="回传告警" onSignedOut={vi.fn()} />);
    await user.click(await screen.findByText(sshReturn.message));
    const detail = screen.getByRole("dialog", { name: "告警详细信息" });
    expect(within(detail).getByText("回传文件")).toBeInTheDocument();
    expect(within(detail).getAllByText("report.txt").length).toBeGreaterThan(0);
    expect(within(detail).getByText("文件大小")).toBeInTheDocument();
    expect(within(detail).getByText("7.7 KiB")).toBeInTheDocument();
    expect(within(detail).getByText("本次回传流量")).toBeInTheDocument();
    expect(within(detail).getByText("7.9 KiB")).toBeInTheDocument();
    expect(within(detail).getByText("传输命令")).toBeInTheDocument();
    expect(within(detail).getByText("/usr/bin/tar -C '/data/my project' -cf - rtl")).toBeInTheDocument();
  });

  it("expands an occurrence and distinguishes agent observation from gateway decision", async () => {
    vi.mocked(fetch).mockImplementation(() => Promise.resolve(response(stream)));
    const user = userEvent.setup();
    render(<AlertStreamPage onSignedOut={vi.fn()} />);
    const domain = await screen.findByText("daily-cloudcode-pa.googleapis.com");
    await user.click(domain.closest(".alert-stream-row") as HTMLElement);

    const detail = screen.getByRole("dialog", { name: "告警详细信息" });
    expect(within(detail).getByText(/网关按源 IP、时间和域名关联结果为放行/)).toBeInTheDocument();
    expect(within(detail).getAllByText("daily-cloudcode-pa.googleapis.com").length).toBeGreaterThan(0);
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

  it("adds the alert process, domain or IP directly to the matching whitelist", async () => {
    const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/alerts/stream?limit=200") return Promise.resolve(response(stream));
      if (init?.method === "POST") {
        requests.push({ url, body: JSON.parse(String(init.body)) as Record<string, unknown> });
        return Promise.resolve(response({ id: `created-${requests.length}` }, 201));
      }
      return Promise.resolve(response({}, 404));
    });
    const user = userEvent.setup();
    render(<AlertStreamPage onSignedOut={vi.fn()} />);
    await screen.findByText("daily-cloudcode-pa.googleapis.com");

    await user.click(screen.getByText("daily-cloudcode-pa.googleapis.com").closest(".alert-stream-row") as HTMLElement);
    let dialog = screen.getByRole("dialog", { name: "告警详细信息" });
    await user.click(within(dialog).getByRole("button", { name: "进程加入白名单" }));
    expect(await within(dialog).findByText(/已加入进程白名单/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "域名加入白名单" }));
    expect(await within(dialog).findByText(/已加入外发目的白名单/)).toBeInTheDocument();
    expect(requests[0]).toEqual({
      url: "/api/v1/process-whitelist",
      body: {
        executable: "/home/wangxinyao/.local/opt/antigravity/agy",
        label: "agy",
        reason: "从安全告警 event-proxy-known 添加"
      }
    });
    expect(requests[1]).toEqual({
      url: "/api/v1/whitelist",
      body: {
        type: "domain",
        value: "daily-cloudcode-pa.googleapis.com",
        reason: "从安全告警 event-proxy-known 添加"
      }
    });

    await user.click(within(dialog).getByRole("button", { name: "关闭告警详情" }));
    await user.click(screen.getByText(/Server returned source.zip/).closest(".alert-stream-row") as HTMLElement);
    dialog = screen.getByRole("dialog", { name: "告警详细信息" });
    await user.click(within(dialog).getByRole("button", { name: "IP 加入白名单" }));
    expect(await within(dialog).findByText(/IP 172\.16\.10\.253 已加入外发目的白名单/)).toBeInTheDocument();
    expect(requests[2].body).toEqual({
      type: "ip",
      value: "172.16.10.253",
      reason: "从安全告警 event-rdp 添加"
    });
  });
});
