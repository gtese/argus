import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DiscoveryPage } from "./Discovery";

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" }
    })
  );
}

const scope = {
  id: "scope-1",
  cidr: "172.16.50.0/24",
  label: "机房管理网",
  enabled: true
};
const fingerprint = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789";

const host = {
  id: "host-1",
  ip: "172.16.50.135",
  address: "172.16.50.135",
  hostname: "trivm135.tri.local",
  reachable: true,
  ssh_open: true,
  open_ports: [22, 443],
  ssh_host_key_fingerprint: fingerprint,
  observed_at: "2026-12-15T10:00:00Z"
};

describe("DiscoveryPage", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("shows registered scopes, scan history, and service availability", async () => {
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url === "/api/v1/scan/runs" && init?.method === "POST") {
        return json({ id: "run-2", scope_cidr: "172.16.50.0/24", status: "queued" }, 202);
      }
      if (url.startsWith("/api/v1/scan/runs")) {
        return json({
          runs: [
            {
              id: "run-1",
              cidr: "172.16.50.0/24",
              status: "succeeded",
              reachable_hosts: 1,
              discovered_hosts: 1,
              started_at: "2026-12-15T10:00:00Z"
            }
          ]
        });
      }
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [host] });
      if (url.startsWith("/api/v1/deployments")) return json({ deployments: [] });
      if (url === "/api/v1/credentials") return json({ credentials: [] });
      return json({}, 404);
    });

    render(<DiscoveryPage onSignedOut={vi.fn()} />);

    expect((await screen.findAllByText("172.16.50.0/24")).length).toBeGreaterThan(0);
    expect(screen.getByText("trivm135.tri.local")).toBeInTheDocument();
    expect(screen.getByText("TCP 22")).toBeInTheDocument();
    expect(screen.getByText("22, 443")).toBeInTheDocument();
    expect(screen.getAllByText("已完成").length).toBeGreaterThan(0);

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "开始受限扫描" }));
    await waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/scan/runs" && init?.method === "POST"
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String(call?.[1]?.body))).toEqual({
        scope_cidr: "172.16.50.0/24"
      });
    });
  });

  it("requests explicit host-key confirmation and never stores deployment secrets", async () => {
    let created = false;
    const deployment = {
      id: "deploy-1",
      address: host.address,
      hostname: host.hostname,
      status: "queued",
      created_at: "2026-12-15T10:05:00Z"
    };
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url.startsWith("/api/v1/scan/runs")) {
        return json({
          runs: [
            {
              id: "run-1",
              scope_cidr: "172.16.50.0/24",
              status: "succeeded",
              total_hosts: 1,
              hosts_up: 1
            }
          ]
        });
      }
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [host] });
      if (url.startsWith("/api/v1/deployments") && (!init?.method || init.method === "GET")) {
        return json({ deployments: created ? [deployment] : [] });
      }
      if (url === "/api/v1/deployments" && init?.method === "POST") {
        created = true;
        return json({ deployment }, 201);
      }
      if (url === "/api/v1/credentials") return json({ credentials: [] });
      return json({}, 404);
    });

    const user = userEvent.setup();
    render(<DiscoveryPage onSignedOut={vi.fn()} />);
    await screen.findAllByText("172.16.50.0/24");
    await user.click(screen.getByRole("button", { name: "主动部署" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("主机密钥指纹")).toHaveValue(fingerprint);
    expect(within(dialog).getByText(/服务端会在任务开始时自动创建一次性注册令牌/)).toBeInTheDocument();

    await user.type(within(dialog).getByLabelText("SSH 用户名"), "deploy-admin");
    await user.type(within(dialog).getByLabelText("SSH 密码"), "TemporarySecret!123");
    await user.click(
      within(dialog).getByLabelText(/我已核对并确认这是目标服务器的 SSH 主机密钥指纹/)
    );
    await user.click(
      within(dialog).getByLabelText(/由平台加密保存本次凭据/)
    );
    await user.type(within(dialog).getByLabelText("凭据标签"), "机房批处理");
    await user.click(within(dialog).getByRole("button", { name: "确认并创建部署任务" }));

    await waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/deployments" && init?.method === "POST"
      );
      expect(call).toBeDefined();
      const payload = JSON.parse(String(call?.[1]?.body));
      expect(payload).toMatchObject({
        host: host.address,
        port: 22,
        username: "deploy-admin",
        auth_type: "password",
        password: "TemporarySecret!123",
        host_key_fingerprint: fingerprint,
        confirm_host_key: true,
        save_credential: true,
        label: "机房批处理"
      });
    });
    expect(document.body.textContent).not.toContain("TemporarySecret!123");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("deletes a saved credential only with a reason and shows only metadata", async () => {
    let credentialPresent = true;
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url.startsWith("/api/v1/scan/runs")) return json({ runs: [] });
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [] });
      if (url.startsWith("/api/v1/deployments")) return json({ deployments: [] });
      if (url === "/api/v1/credentials") {
        return json({
          credentials: credentialPresent
            ? [
                {
                  id: "cred-1",
                  label: "机房批处理",
                  username: "deploy-admin",
                  ssh_port: 22,
                  auth_type: "password"
                }
              ]
            : []
        });
      }
      if (url === "/api/v1/credentials/cred-1" && init?.method === "DELETE") {
        credentialPresent = false;
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return json({}, 404);
    });

    vi.spyOn(window, "confirm").mockReturnValue(true);
    vi.spyOn(window, "prompt").mockReturnValue("管理员离职，移除复用凭据");
    const user = userEvent.setup();
    render(<DiscoveryPage onSignedOut={vi.fn()} />);
    await screen.findAllByText("172.16.50.0/24");
    await user.click(screen.getByRole("tab", { name: /已保存凭据/ }));
    expect(await screen.findByText("机房批处理")).toBeInTheDocument();
    expect(screen.queryByText("TemporarySecret!123")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "删除" }));

    await waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/credentials/cred-1" && init?.method === "DELETE"
      );
      expect(call).toBeDefined();
      expect(JSON.parse(String(call?.[1]?.body))).toEqual({
        reason: "管理员离职，移除复用凭据"
      });
    });
    expect(screen.queryByText("机房批处理")).not.toBeInTheDocument();
  });
});
