import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

function jsonResponse(body: unknown, status = 200): Promise<Response> {
  return Promise.resolve(response(body, status));
}

describe("Argus administrator console", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("logs in through the local administrator endpoint", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ error: "unauthorized" }, 401);
      if (url === "/api/v1/auth/login") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices" || url.startsWith("/api/v1/events")) return jsonResponse([]);
      return jsonResponse({ error: "not found" }, 404);
    });

    const user = userEvent.setup();
    render(<App />);

    await screen.findByRole("heading", { name: "登录 Argus" });
    await user.type(screen.getByLabelText("管理员账号"), "admin");
    await user.type(screen.getByLabelText("密码"), "correct horse battery staple");
    await user.click(screen.getByRole("button", { name: "进入安全控制台" }));

    expect(await screen.findByRole("heading", { name: "运行态势总览" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.objectContaining({
        method: "POST",
        credentials: "include",
        body: expect.stringContaining('"username":"admin"')
      })
    );
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("shows a clear error when the administrator password is wrong", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ error: "unauthorized" }, 401);
      if (url === "/api/v1/auth/login") return jsonResponse({ error: "invalid credentials" }, 401);
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "登录 Argus" });
    await user.type(screen.getByLabelText("管理员账号"), "admin");
    await user.type(screen.getByLabelText("密码"), "wrong");
    await user.click(screen.getByRole("button", { name: "进入安全控制台" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("invalid credentials");
  });

  it("renders a managed server's read-only inventory and recent events", async () => {
    const fetchMock = vi.mocked(fetch);
    const now = new Date().toISOString();
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices") {
        return jsonResponse({
          devices: [
            {
              id: "device-001",
              hostname: "trivm110",
              ip: "172.16.50.110",
              agent_version: "0.1.0",
              online: true,
              last_seen_at: now
            }
          ]
        });
      }
      if (url.startsWith("/api/v1/events")) {
        return jsonResponse({
          events: [
            {
              received_at: now,
              event: {
                event_id: "event-hb",
                device_id: "device-001",
                host: { hostname: "trivm110", ip: "172.16.50.110" },
                kind: "client.heartbeat",
                collected_at: now,
                attributes: {
                  os_name: "Rocky Linux 8.10",
                  kernel_version: "4.18.0-553.el8_10.x86_64",
                  installed_packages: "612",
                  available_updates: "3",
                  reboot_required: "false",
                  mounts: "/:xfs,/boot:xfs"
                }
              }
            },
            {
              received_at: now,
              event: {
                event_id: "event-sudo",
                device_id: "device-001",
                host: { hostname: "trivm110", ip: "172.16.50.110" },
                kind: "inventory.sudo",
                collected_at: now,
                attributes: {
                  uid_zero_accounts: "root",
                  sudo_members: "ops"
                }
              }
            },
            {
              received_at: now,
              event: {
                event_id: "event-fw",
                device_id: "device-001",
                host: { hostname: "trivm110", ip: "172.16.50.110" },
                kind: "inventory.firewall",
                collected_at: now,
                attributes: {
                  service_active: "active",
                  zone: "public",
                  services: "ssh",
                  ports: "22/tcp",
                  rule_count: "3"
                }
              }
            }
          ]
        });
      }
      return jsonResponse({}, 404);
    });

    render(<App />);

    expect((await screen.findAllByText("trivm110")).length).toBeGreaterThan(0);
    expect(screen.getByText("Rocky Linux 8.10")).toBeInTheDocument();
    expect(screen.getByText("root")).toBeInTheDocument();
    expect(screen.getByText("ops")).toBeInTheDocument();
    expect(screen.getByText("firewalld 运行中")).toBeInTheDocument();
    expect(screen.getByText("612")).toBeInTheDocument();
    expect(screen.getByText("sudo 账号盘点")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/events?limit=100&device_id=device-001&scope=security",
      expect.objectContaining({ credentials: "include" })
    );
  });

  it("creates a one-time enrollment token without browser storage", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices" || url.startsWith("/api/v1/events")) return jsonResponse([]);
      if (url === "/api/v1/enrollment-tokens" && init?.method === "POST") {
        return jsonResponse({
          token: "enroll_secret_token",
          expires_at: new Date(Date.now() + 600_000).toISOString()
        });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("还没有受管服务器");
    await user.click(screen.getByRole("button", { name: "接入新服务器" }));

    const dialog = await screen.findByRole("dialog");
    await within(dialog).findByText("enroll_secret_token");
    const commandText = within(dialog).getByText(/argus-agent enroll/);
    expect(commandText).toBeInTheDocument();
    expect(within(dialog).getByText(/sha256sum -c argus-agent\.sha256/)).toBeInTheDocument();
    expect(within(dialog).getByText(/522b76da2b540fecc6452f076ec00d6d674c9c034d522ac3e3c0d6def7794c98/)).toBeInTheDocument();
    expect(within(dialog).getByText(/update-ca-trust extract/)).toBeInTheDocument();
    expect(
      within(dialog).getByText(/--ca-file \/etc\/pki\/ca-trust\/source\/anchors\/argus-tri-ca\.crt/)
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/systemctl enable --now argus-agent/)).toBeInTheDocument();
    expect(commandText.textContent).not.toContain("enroll_secret_token");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/enrollment-tokens",
        expect.objectContaining({ method: "POST", credentials: "include" })
      )
    );
  });

  it("returns to login when enrollment-token creation reports an expired session", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices") return jsonResponse({ devices: [] });
      if (url === "/api/v1/enrollment-tokens" && init?.method === "POST") {
        return jsonResponse({ error: "unauthorized" }, 401);
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("还没有受管服务器");
    await user.click(screen.getByRole("button", { name: "接入新服务器" }));

    expect(await screen.findByRole("heading", { name: "登录 Argus" })).toBeInTheDocument();
  });

  it("shows a service error rather than logging out on a server failure", async () => {
    vi.mocked(fetch).mockResolvedValue(response({ error: "database unavailable" }, 503));

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent("database unavailable");
    expect(screen.getByRole("button", { name: "重试连接" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "登录 Argus" })).not.toBeInTheDocument();
  });

  it("links to enterprise OIDC login when the server enables it", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ error: "unauthorized" }, 401);
      if (url === "/api/v1/auth/oidc/status") {
        return jsonResponse({
          enabled: true,
          login_url: "https://sec.tri.local/api/v1/auth/oidc/login"
        });
      }
      return jsonResponse({}, 404);
    });

    render(<App />);

    const link = await screen.findByRole("link", { name: "使用企业统一身份登录" });
    expect(link).toHaveAttribute(
      "href",
      "https://sec.tri.local/api/v1/auth/oidc/login"
    );
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("adds and deletes an internal destination rule with an audit reason", async () => {
    const fetchMock = vi.mocked(fetch);
    const rules = [
      {
        id: "rule-existing",
        type: "domain",
        value: "*.tri.local",
        reason: "企业内网域名",
        created_by: "admin",
        created_at: new Date().toISOString()
      }
    ];
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices" || url.startsWith("/api/v1/events")) return jsonResponse([]);
      if (url === "/api/v1/whitelist" && (!init?.method || init.method === "GET")) {
        return jsonResponse({ rules: [...rules] });
      }
      if (url === "/api/v1/whitelist" && init?.method === "POST") {
        const body = JSON.parse(String(init.body));
        const created = {
          id: "rule-created",
          ...body,
          created_by: "admin",
          created_at: new Date().toISOString()
        };
        rules.push(created);
        return jsonResponse(created, 201);
      }
      if (url === "/api/v1/whitelist/rule-created" && init?.method === "DELETE") {
        return Promise.resolve(response(undefined, 204));
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal("confirm", vi.fn(() => true));
    vi.stubGlobal("prompt", vi.fn(() => "CHG-2026-002 规则已失效"));

    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "运行态势总览" });
    await user.click(screen.getByRole("button", { name: "外发白名单" }));

    expect(await screen.findByText("*.tri.local")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("规则类型"), "cidr");
    await user.type(screen.getByLabelText("规则值"), "10.20.0.0/16");
    await user.type(screen.getByLabelText("变更原因"), "CHG-2026-001 内部研发网段");
    await user.click(screen.getByRole("button", { name: "添加白名单" }));

    expect(await screen.findByText("10.20.0.0/16")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/whitelist",
      expect.objectContaining({
        method: "POST",
        credentials: "include",
        body: JSON.stringify({
          type: "cidr",
          value: "10.20.0.0/16",
          reason: "CHG-2026-001 内部研发网段"
        })
      })
    );

    await user.click(screen.getByRole("button", { name: "删除 10.20.0.0/16" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/whitelist/rule-created",
        expect.objectContaining({
          method: "DELETE",
          credentials: "include",
          body: JSON.stringify({ reason: "CHG-2026-002 规则已失效" })
        })
      )
    );
    expect(screen.queryByText("10.20.0.0/16")).not.toBeInTheDocument();
  });

  it("opens the account directory from the main navigation", async () => {
    const fetchMock = vi.mocked(fetch);
    const now = new Date().toISOString();
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices") {
        return jsonResponse({
          devices: [
            {
              id: "device-135",
              hostname: "trivm135.tri.local",
              ip: "172.16.50.135"
            }
          ]
        });
      }
      if (url.startsWith("/api/v1/events")) return jsonResponse([]);
      if (url === "/api/v1/accounts") {
        return jsonResponse({
          accounts: [
            {
              device_id: "device-135",
              uid: 1423602104,
              username: "linyiyao",
              account_source: "ad",
              first_seen_at: now,
              last_seen_at: now
            }
          ]
        });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "运行态势总览" });
    await user.click(screen.getByRole("button", { name: "账号目录" }));

    expect(
      await screen.findByRole("heading", { name: "账号目录" })
    ).toBeInTheDocument();
    expect(await screen.findByText("linyiyao")).toBeInTheDocument();
    const row = screen.getByText("linyiyao").closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText("AD")).toBeInTheDocument();
    expect(within(row as HTMLElement).getByText("1423602104")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/accounts",
      expect.objectContaining({ credentials: "include" })
    );
  });

  it("filters alerts, opens evidence, and acknowledges then closes an alert", async () => {
    const fetchMock = vi.mocked(fetch);
    const alerts = [
      {
        id: "alert-001",
        status: "open",
        kind: "destination.external",
        title: "检测到外部目的地连接",
        message: "curl 连接 203.0.113.9:443",
        device_id: "device-001",
        actor: "user",
        process: "/usr/bin/curl",
        program_name: "curl",
        destination_ip: "203.0.113.9",
        destination_domain: "unknown.example",
        destination_port: 443,
        url: "https://unknown.example/report?token=%5BREDACTED%5D&file=42",
        url_source: "browser_extension",
        browser: "firefox",
        occurrence_count: 3,
        created_at: new Date().toISOString(),
        last_seen_at: new Date().toISOString(),
        last_event_id: "event-network-001"
      }
    ];
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices" || url.startsWith("/api/v1/events")) return jsonResponse([]);
      if (url.startsWith("/api/v1/alerts?") && (!init?.method || init.method === "GET")) {
        return jsonResponse({ alerts: alerts.map((alert) => ({ ...alert })) });
      }
      if (url === "/api/v1/alerts/alert-001/ack" && init?.method === "POST") {
        alerts[0].status = "acknowledged";
        return jsonResponse(alerts[0]);
      }
      if (url === "/api/v1/alerts/alert-001/close" && init?.method === "POST") {
        alerts[0].status = "closed";
        return jsonResponse(alerts[0]);
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "运行态势总览" });
    await user.click(screen.getByRole("button", { name: "告警中心" }));

    expect(await screen.findByText("检测到外部目的地连接")).toBeInTheDocument();
    expect(screen.getByText("次数：3")).toBeInTheDocument();
    expect(screen.getByText("程序：curl")).toBeInTheDocument();
    expect(screen.getByText("端口：443")).toBeInTheDocument();
    expect(screen.getByText("浏览器：firefox")).toBeInTheDocument();
    expect(screen.getByText("https://unknown.example/report?token=%5BREDACTED%5D&file=42")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/alerts?status=all&limit=200",
        expect.objectContaining({ credentials: "include" })
      )
    );
    await user.click(screen.getByRole("button", { name: "未处理" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/alerts?status=open&limit=200",
        expect.objectContaining({ credentials: "include" })
      )
    );
    expect(await screen.findByText("检测到外部目的地连接")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "查看证据" }));
    const drawer = screen.getByRole("dialog", { name: "告警证据" });
    expect(within(drawer).getByText(/"destination_ip": "203\.0\.113\.9"/)).toBeInTheDocument();
    await user.click(within(drawer).getByRole("button", { name: "关闭证据" }));

    await user.click(screen.getByRole("button", { name: "确认告警" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/alerts/alert-001/ack",
        expect.objectContaining({ method: "POST", credentials: "include" })
      )
    );
    await waitFor(() =>
      expect(screen.queryByText("检测到外部目的地连接")).not.toBeInTheDocument()
    );
    await user.click(screen.getByRole("button", { name: "已确认" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/alerts?status=acknowledged&limit=200",
        expect.objectContaining({ credentials: "include" })
      )
    );
    expect(await screen.findByText("检测到外部目的地连接")).toBeInTheDocument();
    const article = screen.getByText("检测到外部目的地连接").closest("article");
    expect(article).not.toBeNull();
    expect(within(article as HTMLElement).getByText("已确认")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "关闭告警" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/alerts/alert-001/close",
        expect.objectContaining({ method: "POST", credentials: "include" })
      )
    );
    await waitFor(() =>
      expect(screen.queryByText("检测到外部目的地连接")).not.toBeInTheDocument()
    );
    await user.click(screen.getByRole("button", { name: "已关闭" }));
    expect(await screen.findByText("检测到外部目的地连接")).toBeInTheDocument();
    const closedArticle = screen.getByText("检测到外部目的地连接").closest("article");
    expect(closedArticle).not.toBeNull();
    expect(within(closedArticle as HTMLElement).getByText("已关闭")).toBeInTheDocument();
  });
});
