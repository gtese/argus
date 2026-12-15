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
      "/api/v1/events?limit=100&device_id=device-001",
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
});
