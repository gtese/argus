import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AlertsPage } from "./AlertCenter";
import type { Device } from "./types";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

const device: Device = {
  id: "device-135",
  hostname: "trivm135.tri.local",
  ip: "172.16.50.135",
  online: true
};

const alerts = [
  {
    id: "egress-1",
    status: "open",
    kind: "external_destination",
    severity: "high",
    category: "egress",
    title: "External destination observed",
    message: "firefox connected to 199.232.161.91:443",
    device_id: "device-135",
    actor: "linyiyao",
    actor_account_source: "ad",
    process: "/usr/lib64/firefox/firefox",
    program_name: "firefox",
    destination_ip: "199.232.161.91",
    destination_ip_info: {
      ip: "199.232.161.91",
      status: "resolved",
      country: "United States",
      region: "Missouri",
      city: "Kansas City",
      asn: 396982,
      as_org: "Google LLC"
    },
    destination_domain: "example.com",
    destination_port: 443,
    occurrence_count: 4,
    last_seen_at: "2026-12-16T03:20:00Z"
  },
  {
    id: "rdp-1",
    status: "open",
    kind: "remote_session_egress",
    severity: "critical",
    category: "remote_session",
    title: "RDP returned data to remote client",
    message: "xrdp returned 20.5 MiB",
    device_id: "device-135",
    actor: "root",
    process: "/usr/sbin/xrdp",
    program_name: "xrdp",
    destination_ip: "10.1.1.8",
    destination_port: 3389,
    occurrence_count: 1,
    last_seen_at: "2026-12-16T03:21:00Z",
    evidence: { protocol: "rdp", bytes_out_delta: 21500000, audit_level: "session_traffic" }
  },
  {
    id: "content-1",
    status: "acknowledged",
    kind: "content.match",
    severity: "medium",
    category: "content",
    title: "敏感内容外发",
    message: "命中凭据规则",
    device_id: "device-other",
    actor: "user",
    program_name: "curl",
    destination_domain: "upload.example",
    destination_port: 443,
    occurrence_count: 2,
    last_seen_at: "2026-12-16T03:22:00Z",
    evidence: { content_type: "credential", masked_hash: "hmac:beef", body: "RAW-BODY" }
  }
];

describe("security alert center", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("classifies alerts and sends category, severity, device and search filters to the server", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/api/v1/alerts?")) {
        return jsonResponse({
          alerts,
          has_more: false,
          facets: {
            categories: { egress: 1, remote_session: 1, content: 1 },
            severities: { high: 1, critical: 1, medium: 1 },
            statuses: { open: 2, acknowledged: 1 },
            devices: { "device-135": 2, "device-other": 1 }
          }
        });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<AlertsPage devices={[device]} onSignedOut={vi.fn()} />);

    expect(await screen.findByText("External destination observed")).toBeInTheDocument();
    expect(screen.getByText("账号：linyiyao（AD）")).toBeInTheDocument();
    expect(screen.getByText("位置：United States · Missouri · Kansas City · AS396982 Google LLC")).toBeInTheDocument();
    expect(screen.getByLabelText("告警态势摘要")).toHaveTextContent("未处理告警2");
    expect(screen.getByLabelText("告警态势摘要")).toHaveTextContent("涉及资产2");
    expect(screen.queryByText("RAW-BODY")).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: /远程会话回传/ }));
    await waitFor(() => {
      const request = String(fetchMock.mock.calls.at(-1)?.[0]);
      expect(request).toContain("category=remote_session");
    });
    expect(screen.getByText("RDP returned data to remote client")).toBeInTheDocument();
    expect(screen.queryByText("External destination observed")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("严重级别"), "critical");
    await waitFor(() => {
      const request = String(fetchMock.mock.calls.at(-1)?.[0]);
      expect(request).toContain("severity=critical");
    });

    await user.selectOptions(screen.getByLabelText("服务器"), "device-135");
    await user.type(screen.getByLabelText("搜索告警"), "xrdp");
    await user.click(screen.getByRole("button", { name: "搜索" }));
    await waitFor(() => {
      const request = String(fetchMock.mock.calls.at(-1)?.[0]);
      expect(request).toContain("device_id=device-135");
      expect(request).toContain("q=xrdp");
    });
    expect(screen.getByText("RDP returned data to remote client")).toBeInTheDocument();
  });

  it("loads the next server page with the returned cursor", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("cursor=cursor-2")) {
        return jsonResponse({
          alerts: [{ ...alerts[1], id: "rdp-2", title: "RDP second page" }],
          has_more: false
        });
      }
      return jsonResponse({
        alerts: [alerts[0]],
        has_more: true,
        next_cursor: "cursor-2"
      });
    });

    const user = userEvent.setup();
    render(<AlertsPage devices={[device]} onSignedOut={vi.fn()} />);
    expect(await screen.findByText("External destination observed")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "加载更多告警" }));

    expect(await screen.findByText("RDP second page")).toBeInTheDocument();
    expect(screen.getByText("External destination observed")).toBeInTheDocument();
    expect(String(fetchMock.mock.calls.at(-1)?.[0])).toContain("cursor=cursor-2");
    expect(screen.queryByRole("button", { name: "加载更多告警" })).not.toBeInTheDocument();
  });

  it("shows structured remote-session evidence without rendering arbitrary body fields", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ alerts: [alerts[2]] }));
    const user = userEvent.setup();
    render(<AlertsPage devices={[device]} onSignedOut={vi.fn()} />);

    const opener = await screen.findByRole("button", { name: "查看证据" });
    opener.focus();
    await user.click(opener);
    const drawer = screen.getByRole("dialog", { name: "告警证据" });
    expect(within(drawer).getByRole("button", { name: "关闭证据" })).toHaveFocus();
    expect(within(drawer).getByText("内容命中")).toBeInTheDocument();
    expect(within(drawer).getByText(/hmac:beef/)).toBeInTheDocument();
    expect(within(drawer).queryByText(/RAW-BODY/)).not.toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "告警证据" })).not.toBeInTheDocument());
    expect(opener).toHaveFocus();
  });

  it("keeps confirmed file-transfer evidence visible in the alert drawer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      alerts: [{
        ...alerts[1],
        kind: "remote_session_egress",
        title: "File transfer returned through remote SSH session",
        message: "2.1 MiB returned during a transfer confirmed by sftp-server",
        evidence: {
          protocol: "ssh",
          session_id: "session-confirmed-1",
          bytes_out_delta: 2202009,
          bytes_out_total: 4404019,
          audit_level: "file_transfer_confirmed",
          file_transfer_confirmed: true,
          transfer_process: "sftp-server",
          content_visibility: "unsupported",
          raw_body: "MUST-NOT-LEAK"
        }
      }]
    }));
    const user = userEvent.setup();
    render(<AlertsPage devices={[device]} onSignedOut={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: "查看证据" }));
    const drawer = screen.getByRole("dialog", { name: "告警证据" });
    expect(within(drawer).getByText("已确认 · sftp-server")).toBeInTheDocument();
    expect(within(drawer).getByText("2.1 MiB")).toBeInTheDocument();
    expect(within(drawer).queryByText("MUST-NOT-LEAK")).not.toBeInTheDocument();
  });

  it("shows confirmed RDP file-return metadata without file contents", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({
      alerts: [{
        ...alerts[1],
        kind: "remote_session_egress",
        title: "File transfer returned through remote RDP session",
        message: "Server returned file 123(复件).txt to RDP client 172.16.10.253:62534",
        process: "/usr/sbin/xrdp-chansrv",
        program_name: "xrdp-chansrv",
        evidence: {
          protocol: "rdp",
          session_id: "rdp-display-10-pid-128042",
          audit_level: "file_transfer_confirmed",
          file_transfer_confirmed: true,
          transfer_process: "xrdp-chansrv",
          transfer_direction: "server_to_client",
          file_name: "123(复件).txt",
          file_names: ["123.txt", "123(复件).txt"],
          source_path: "/home/linyiyao/桌面/123(复件).txt",
          remote_computer: "tri-mac-006",
          rdp_display: "10",
          content_visibility: "unsupported",
          file_content: "MUST-NOT-LEAK"
        }
      }]
    }));
    const user = userEvent.setup();
    render(<AlertsPage devices={[device]} onSignedOut={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: "查看证据" }));
    const drawer = screen.getByRole("dialog", { name: "告警证据" });
    expect(within(drawer).getByText("已确认 · xrdp-chansrv")).toBeInTheDocument();
    expect(within(drawer).getByText("123.txt、123(复件).txt")).toBeInTheDocument();
    expect(within(drawer).getAllByText("/home/linyiyao/桌面/123(复件).txt").length).toBeGreaterThan(0);
    expect(within(drawer).getByText(/tri-mac-006/)).toBeInTheDocument();
    expect(within(drawer).queryByText("MUST-NOT-LEAK")).not.toBeInTheDocument();
  });
});
