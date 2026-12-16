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
    await user.selectOptions(within(dialog).getByLabelText("sudo 方式"), "sudo_password");
    await user.type(within(dialog).getByLabelText("sudo 密码"), "SudoSecret!456");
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
        sudo_mode: "sudo_password",
        sudo_password: "SudoSecret!456",
        host_key_fingerprint: fingerprint,
        confirm_host_key: true,
        save_credential: true,
        label: "机房批处理"
      });
    });
    expect(document.body.textContent).not.toContain("TemporarySecret!123");
    expect(document.body.textContent).not.toContain("SudoSecret!456");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("marks managed hosts and reuses the saved target credential by default", async () => {
    let deployed = false;
    const savedCredential = {
      id: "credential-135",
      label: "linyiyao",
      host: "172.16.50.135",
      port: 22,
      username: "linyiyao",
      auth_type: "password",
      sudo_mode: "same_password",
      reuse_allowed: true
    };
    const managedDevice = {
      id: "device-135",
      hostname: "trivm135.tri.local",
      ip: "172.16.50.135",
      agent_version: "0.4.5",
      online: true
    };
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url.startsWith("/api/v1/scan/runs")) {
        return json({
          runs: [{ id: "run-1", scope_cidr: "172.16.50.0/24", status: "succeeded" }]
        });
      }
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [host] });
      if (url === "/api/v1/deployments" && init?.method === "POST") {
        deployed = true;
        return json({ id: "redeploy-135", status: "queued" }, 201);
      }
      if (url.startsWith("/api/v1/deployments")) {
        return json({
          deployments: deployed
            ? [{ id: "redeploy-135", address: host.address, status: "queued" }]
            : []
        });
      }
      if (url === "/api/v1/credentials") return json({ credentials: [savedCredential] });
      return json({}, 404);
    });

    const user = userEvent.setup();
    render(<DiscoveryPage devices={[managedDevice]} onSignedOut={vi.fn()} />);
    expect(await screen.findByText("已纳管 · 在线")).toBeInTheDocument();
    expect(screen.getByText("Agent 0.4.5")).toBeInTheDocument();
    const redeploy = screen.getByRole("button", { name: "重新部署" });
    redeploy.focus();
    await user.click(redeploy);

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "关闭部署对话框" })).toHaveFocus();
    expect(within(dialog).getByText(/默认复用所选凭据/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("选择已保存凭据")).toHaveValue("credential-135");
    expect(within(dialog).getByLabelText("SSH 用户名")).toHaveValue("linyiyao");
    expect(within(dialog).queryByLabelText("SSH 密码")).not.toBeInTheDocument();
    await user.click(
      within(dialog).getByLabelText(/我已核对并确认这是目标服务器的 SSH 主机密钥指纹/)
    );
    await user.click(within(dialog).getByRole("button", { name: "确认并创建部署任务" }));

    await waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/deployments" && init?.method === "POST"
      );
      expect(call).toBeDefined();
      const payload = JSON.parse(String(call?.[1]?.body));
      expect(payload).toMatchObject({
        host: "172.16.50.135",
        port: 22,
        username: "linyiyao",
        auth_type: "password",
        sudo_mode: "same_password",
        credential_id: "credential-135",
        confirm_host_key: true,
        save_credential: false
      });
      expect(payload).not.toHaveProperty("password");
    });
  });

  it("allows cross-host credential reuse only after explicit confirmation", async () => {
    let deployed = false;
    const savedCredential = {
      id: "credential-132",
      label: "linyiyao",
      host: "172.16.50.132",
      port: 22,
      username: "linyiyao",
      auth_type: "password",
      sudo_mode: "same_password",
      reuse_allowed: true
    };
    vi.mocked(fetch).mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url.startsWith("/api/v1/scan/runs")) {
        return json({
          runs: [{ id: "run-1", scope_cidr: "172.16.50.0/24", status: "succeeded" }]
        });
      }
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [host] });
      if (url === "/api/v1/deployments" && init?.method === "POST") {
        deployed = true;
        return json({ id: "reuse-135", status: "queued" }, 201);
      }
      if (url.startsWith("/api/v1/deployments")) {
        return json({ deployments: deployed ? [{ id: "reuse-135", address: host.address, status: "queued" }] : [] });
      }
      if (url === "/api/v1/credentials") return json({ credentials: [savedCredential] });
      return json({}, 404);
    });

    const user = userEvent.setup();
    render(<DiscoveryPage onSignedOut={vi.fn()} />);
    await screen.findAllByText("172.16.50.0/24");
    await user.click(screen.getByRole("button", { name: "主动部署" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/当前主机没有保存凭据/)).toBeInTheDocument();
    expect(within(dialog).queryByLabelText("SSH 密码")).toBeInTheDocument();

    await user.click(within(dialog).getByLabelText("显式复用其他主机的已保存凭据"));
    await user.selectOptions(
      within(dialog).getByLabelText("选择其他主机的已保存凭据"),
      "credential-132"
    );
    await user.click(
      within(dialog).getByLabelText(/我确认将来源主机的同一账号和端口凭据/)
    );
    await user.click(
      within(dialog).getByLabelText(/我已核对并确认这是目标服务器的 SSH 主机密钥指纹/)
    );
    await user.click(within(dialog).getByRole("button", { name: "确认并创建部署任务" }));

    await waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/deployments" && init?.method === "POST"
      );
      expect(call).toBeDefined();
      const payload = JSON.parse(String(call?.[1]?.body));
      expect(payload).toMatchObject({
        host: "172.16.50.135",
        port: 22,
        username: "linyiyao",
        credential_id: "credential-132",
        allow_credential_reuse: true,
        confirm_host_key: true,
        save_credential: false
      });
      expect(payload).not.toHaveProperty("password");
    });
  });

  it("renders the server scan response shape, actual limits, and gates deployment by SSH evidence", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const secondAddress = "172.16.50.136";
    vi.mocked(fetch).mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") {
        return json({
          scopes: ["172.16.50.0/24"],
          excluded_ips: ["172.16.50.110"],
          platform_ip: "172.16.50.110",
          ports: [22, 443, 8443],
          max_hosts: 254,
          connections_per_second: 20
        });
      }
      if (url.startsWith("/api/v1/scan/runs")) {
        return json({
          runs: [{ id: "run-real", scope_cidr: "172.16.50.0/24", status: "succeeded" }]
        });
      }
      if (url.startsWith("/api/v1/scan/hosts")) {
        return json({
          hosts: [
            {
              address: "172.16.50.135",
              run_id: "run-real",
              reachable: true,
              ssh_available: true,
              ssh_port: 22,
              open_ports: [22, 443],
              host_key_fingerprint: fingerprint
            },
            {
              address: secondAddress,
              run_id: "run-real",
              reachable: true,
              ssh_available: false,
              open_ports: []
            }
          ]
        });
      }
      if (url.startsWith("/api/v1/deployments")) return json({ deployments: [] });
      if (url === "/api/v1/credentials") return json({ credentials: [] });
      return json({}, 404);
    });

    const user = userEvent.setup();
    render(<DiscoveryPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText(/探测端口 22 \/ 443 \/ 8443/)).toBeInTheDocument();
    expect(screen.getByText(/最大主机数 254/)).toBeInTheDocument();
    expect(screen.getByText(/连接速率 20\/秒/)).toBeInTheDocument();
    expect(screen.getByText(/排除 172.16.50.110/)).toBeInTheDocument();
    const deployableRow = screen.getByText("172.16.50.135").closest("tr");
    const blockedRow = screen.getByText(secondAddress).closest("tr");
    expect(deployableRow).not.toBeNull();
    expect(blockedRow).not.toBeNull();
    expect(within(deployableRow!).getByRole("button", { name: "主动部署" })).toBeEnabled();
    expect(within(blockedRow!).getByRole("button", { name: "主动部署" })).toBeDisabled();
    expect(within(blockedRow!).getByText("SSH 服务未开放")).toBeInTheDocument();

    await user.click(within(deployableRow!).getByRole("button", { name: "主动部署" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("主机密钥指纹")).toHaveValue(fingerprint);
    expect(consoleError.mock.calls.flat().join(" ")).not.toMatch(/same key|unique "key"/i);
  });

  it("recognizes saved independent sudo credentials when rotating them", async () => {
    vi.mocked(fetch).mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/scan/scopes") return json({ scopes: [scope] });
      if (url.startsWith("/api/v1/scan/runs")) return json({ runs: [] });
      if (url.startsWith("/api/v1/scan/hosts")) return json({ hosts: [] });
      if (url.startsWith("/api/v1/deployments")) return json({ deployments: [] });
      if (url === "/api/v1/credentials") {
        return json({
          credentials: [
            {
              id: "cred-sudo",
              label: "独立 sudo 凭据",
              username: "deploy-admin",
              ssh_port: 22,
              auth_type: "password",
              sudo_mode: "sudo_password"
            }
          ]
        });
      }
      return json({}, 404);
    });

    const user = userEvent.setup();
    render(<DiscoveryPage onSignedOut={vi.fn()} />);
    await screen.findAllByText("172.16.50.0/24");
    await user.click(screen.getByRole("tab", { name: /已保存凭据/ }));
    await screen.findByText("独立 sudo 凭据");
    await user.click(screen.getByRole("button", { name: "轮换" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("轮换 sudo 方式")).toHaveValue("sudo_password");
    expect(within(dialog).getByLabelText("新 sudo 密码")).toBeInTheDocument();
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
