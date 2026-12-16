import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ProcessWhitelistPage } from "./ProcessWhitelist";

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

describe("ProcessWhitelistPage", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("lists chronyd and adds/removes exact executable paths with audit reasons", async () => {
    const fetchMock = vi.mocked(fetch);
    const entries = [
      {
        id: "chronyd-id",
        executable: "/usr/sbin/chronyd",
        label: "时间同步服务",
        reason: "系统时间同步",
        enabled: true,
        created_by: "admin",
        created_at: new Date().toISOString()
      }
    ];
    fetchMock.mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method || "GET";
      if (url === "/api/v1/process-whitelist" && method === "GET") {
        return response({ entries });
      }
      if (url === "/api/v1/process-whitelist" && method === "POST") {
        const body = JSON.parse(String(init?.body || "{}"));
        const created = {
          id: "dns-id",
          ...body,
          enabled: true,
          created_by: "admin",
          created_at: new Date().toISOString()
        };
        entries.push(created);
        return response(created, 201);
      }
      if (url === "/api/v1/process-whitelist/dns-id" && method === "DELETE") {
        return response(undefined, 204);
      }
      return response({ error: "not found" }, 404);
    });
    vi.stubGlobal("confirm", vi.fn(() => true));
    vi.stubGlobal("prompt", vi.fn(() => "CHG-2026-010 更换时间服务"));

    const user = userEvent.setup();
    render(<ProcessWhitelistPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("/usr/sbin/chronyd")).toBeInTheDocument();
    await user.type(screen.getByLabelText("可执行文件绝对路径"), "/usr/sbin/dnsmasq");
    await user.type(screen.getByLabelText("程序说明"), "内部 DNS 转发");
    await user.type(screen.getByLabelText("加入原因"), "系统 DNS 服务");
    await user.click(screen.getByRole("button", { name: "添加进程白名单" }));

    // The fixture does not deduplicate; the API request shape is the contract under test.
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/process-whitelist",
        expect.objectContaining({
          method: "POST",
          credentials: "include",
          body: JSON.stringify({
            executable: "/usr/sbin/dnsmasq",
            label: "内部 DNS 转发",
            reason: "系统 DNS 服务"
          })
        })
      )
    );

    await user.click(screen.getByRole("button", { name: "删除 /usr/sbin/chronyd" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/process-whitelist/chronyd-id",
        expect.objectContaining({
          method: "DELETE",
          credentials: "include",
          body: JSON.stringify({ reason: "CHG-2026-010 更换时间服务" })
        })
      )
    );
  });

  it("rejects basename/pattern paths before sending a request", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation(async () => response({ entries: [] }));
    const user = userEvent.setup();
    render(<ProcessWhitelistPage onSignedOut={vi.fn()} />);
    await screen.findByText("尚未配置系统进程白名单。");

    await user.type(screen.getByLabelText("可执行文件绝对路径"), "chronyd");
    await user.type(screen.getByLabelText("加入原因"), "非法相对路径");
    await user.click(screen.getByRole("button", { name: "添加进程白名单" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("绝对路径");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("signs out on an expired session", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation(async () => response({ error: "unauthorized" }, 401));
    const onSignedOut = vi.fn();
    render(<ProcessWhitelistPage onSignedOut={onSignedOut} />);
    await waitFor(() => expect(onSignedOut).toHaveBeenCalled());
  });
});
