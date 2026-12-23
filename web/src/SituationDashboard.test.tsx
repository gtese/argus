import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SituationDashboard } from "./SituationDashboard";
import type { AlertStreamItem, Device, EventRecord } from "./types";

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

const now = new Date().toISOString();
const devices: Device[] = [
  {
    id: "device-132",
    hostname: "trivm132.tri.local",
    ip: "172.16.50.132",
    online: true,
    agent_version: "0.5.8",
    last_seen_at: now
  },
  {
    id: "device-135",
    hostname: "trivm135.tri.local",
    ip: "172.16.50.135",
    online: false,
    agent_version: "0.5.8",
    last_seen_at: "2026-12-20T00:00:00Z"
  }
];

const events: EventRecord[] = [
  {
    event_id: "event-network",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    kind: "network.connect",
    collected_at: now,
    actor: { username: "wangxinyao" },
    process: { executable: "/usr/bin/codex" },
    flow: {
      domain: "daily-cloudcode-pa.googleapis.com",
      destination_ip: "172.16.10.253",
      destination_port: 3129,
      via_proxy: true
    }
  },
  {
    event_id: "event-return",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    kind: "remote.session.egress",
    collected_at: now,
    actor: { username: "linyiyao" },
    process: { executable: "/usr/sbin/sshd" },
    attributes: {
      protocol: "ssh",
      file_name: "report.txt",
      bytes_out_delta: "7873",
      transfer_process: "sftp-server"
    }
  },
  {
    event_id: "event-content",
    device_id: "device-135",
    hostname: "trivm135.tri.local",
    kind: "content.match",
    collected_at: now,
    actor: { username: "lujian" },
    content: {
      content_type: "chip_rd",
      rule_ids: ["chip.rtl-indicator"],
      masked_hash: "hmac-sha256:0123456789abcdef"
    },
    flow: { destination_ip: "8.140.217.18", destination_port: 443 }
  }
];

const logs: EventRecord[] = [
  {
    event_id: "event-heartbeat",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    kind: "client.heartbeat",
    collected_at: now,
    attributes: {
      os_name: "Rocky Linux 8.10",
      installed_packages: "612",
      kernel_version: "4.18.0-553.el8_10"
    }
  },
  {
    event_id: "event-sudo",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    kind: "inventory.sudo",
    collected_at: now,
    attributes: { uid_zero_accounts: "root", sudo_members: "ops" }
  },
  {
    event_id: "event-firewall",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    kind: "inventory.firewall",
    collected_at: now,
    attributes: { service_active: "active", zone: "public", rule_count: "3" }
  }
];

const alerts: AlertStreamItem[] = [
  {
    id: "alert-egress",
    kind: "external_destination",
    category: "egress",
    severity: "high",
    title: "External domain observed through proxy",
    message: "daily-cloudcode-pa.googleapis.com via codex through proxy",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    actor: "wangxinyao",
    process: "/usr/bin/codex",
    program_name: "codex",
    destination_domain: "daily-cloudcode-pa.googleapis.com",
    destination_ip: "172.16.10.253",
    destination_port: 3129,
    collected_at: now,
    received_at: now,
    evidence: { decision_basis: "observed_only" }
  },
  {
    id: "alert-return",
    kind: "remote_session_egress",
    category: "remote_session",
    severity: "high",
    title: "File transfer returned through remote SSH session",
    message: "Server returned report.txt (7.7 KiB) to 172.16.10.253:58854 via ssh",
    device_id: "device-132",
    hostname: "trivm132.tri.local",
    actor: "linyiyao",
    process: "/usr/sbin/sshd",
    program_name: "sshd",
    destination_ip: "172.16.10.253",
    destination_port: 58854,
    protocol: "ssh",
    collected_at: now,
    received_at: now,
    evidence: { file_name: "report.txt", file_size_bytes: "7873", bytes_out_delta: "8120" }
  }
];

const remoteSummary = {
  generated_at: now,
  raw_events: 299,
  sessions: 30,
  bytes_out_delta: 2153206312,
  accounts: 10,
  ssh_sessions: 29,
  rdp_sessions: 1,
  activity: Array.from({ length: 24 }, (_, index) => ({
    at: new Date(Date.parse(now) - (23 - index) * 3_600_000).toISOString(),
    count: index === 23 ? 299 : 0
  }))
};

describe("security situation dashboard", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      if (String(input).startsWith("/api/v1/posture/remote-summary")) {
        return Promise.resolve(response(remoteSummary));
      }
      return Promise.resolve(response({
        items: alerts,
        count: alerts.length,
        limit: 200,
        generated_at: now
      }));
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  function renderDashboard() {
    return render(
      <SituationDashboard
        devices={devices}
        events={events}
        logs={logs}
        loading={false}
        refreshing={false}
        error=""
        onRefresh={vi.fn()}
        onEnroll={vi.fn()}
        onSignedOut={vi.fn()}
      />
    );
  }

  it("switches posture dashboards quickly and keeps events, alerts and logs in one feed", async () => {
    const user = userEvent.setup();
    renderDashboard();

    expect(screen.getByRole("heading", { name: "运行态势总览" })).toBeInTheDocument();
    const viewTabs = within(screen.getByRole("tablist", { name: "态势大屏" }));
    expect(viewTabs.getAllByRole("tab")).toHaveLength(5);
    expect(viewTabs.getByRole("tab", { name: /全局安全/ })).toHaveAttribute("aria-selected", "true");

    await user.click(viewTabs.getByRole("tab", { name: /回传审计/ }));
    expect(viewTabs.getByRole("tab", { name: /回传审计/ })).toHaveAttribute("aria-selected", "true");
    expect(await viewTabs.findByRole("tab", { name: /回传审计.*299/ })).toBeInTheDocument();
    expect(screen.getByLabelText("回传审计关键指标")).toHaveTextContent("确认回传");
    expect(await screen.findByLabelText("回传审计关键指标")).toHaveTextContent("30");
    expect(screen.getByLabelText("回传审计关键指标")).toHaveTextContent("2.0 GiB");
    expect(screen.getByLabelText("回传审计关键指标")).toHaveTextContent("10");
    expect(screen.getByLabelText("回传审计关键指标")).toHaveTextContent("29 / 1");
    expect(screen.getByRole("button", { name: /远程回传\s*30/ })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /近24小时共299个信号/ })).toBeInTheDocument();

    const feedTabs = screen.getByRole("tablist", { name: "明细类型" });
    expect(within(feedTabs).getByRole("tab", { name: /告警/ })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText(/report\.txt/)).toBeInTheDocument();

    await user.click(within(feedTabs).getByRole("tab", { name: /日志/ }));
    expect(await screen.findByText("客户端心跳")).toBeInTheDocument();
    await user.click(viewTabs.getByRole("tab", { name: /全局安全/ }));
    expect(await screen.findByText("网络连接")).toBeInTheDocument();
  });

  it("supports keyboard dashboard switching and filters the unified feed", async () => {
    const user = userEvent.setup();
    renderDashboard();
    const viewTabs = within(screen.getByRole("tablist", { name: "态势大屏" }));
    const globalTab = viewTabs.getByRole("tab", { name: /全局安全/ });
    globalTab.focus();
    await user.keyboard("{ArrowRight}");
    expect(viewTabs.getByRole("tab", { name: /外发与代理/ })).toHaveAttribute("aria-selected", "true");

    await user.selectOptions(screen.getByLabelText("态势服务器筛选"), "device-135");
    expect(screen.getByText("trivm135.tri.local", { selector: "strong" })).toBeInTheDocument();

    await user.type(screen.getByLabelText("筛选态势事件"), "no-such-signal");
    expect(await screen.findByText(/当前筛选条件下没有/)).toBeInTheDocument();
  });

  it("keeps fleet inventory visible and handles an empty fleet", () => {
    const { rerender } = renderDashboard();
    expect(screen.getByText("Rocky Linux 8.10")).toBeInTheDocument();
    expect(screen.getByText("root")).toBeInTheDocument();
    expect(screen.getByText("ops")).toBeInTheDocument();
    expect(screen.getByText("firewalld 运行中")).toBeInTheDocument();

    rerender(
      <SituationDashboard
        devices={[]}
        events={[]}
        logs={[]}
        loading={false}
        refreshing={false}
        error=""
        onRefresh={vi.fn()}
        onEnroll={vi.fn()}
        onSignedOut={vi.fn()}
      />
    );
    expect(screen.getByText("还没有受管服务器")).toBeInTheDocument();
  });
});
