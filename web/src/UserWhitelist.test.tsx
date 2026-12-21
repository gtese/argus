import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { UserWhitelistPage } from "./UserWhitelist";

function response(body: unknown, status = 200): Response {
  if (status === 204) return new Response(null, { status });
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("user whitelist policy", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("lists trusted users, adds one and removes it with an audited reason", async () => {
    const entries = [
      {
        id: "user-1",
        username: "tri-model-gw",
        label: "AI 模型网关服务账号",
        reason: "批准的服务账号",
        enabled: true,
        created_by: "admin",
        created_at: "2026-12-21T08:00:00Z"
      }
    ];
    const requests: Array<{ method: string; body?: Record<string, unknown>; url: string }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method || "GET";
      if (url === "/api/v1/user-whitelist" && method === "GET") {
        return response({ entries });
      }
      if (url === "/api/v1/user-whitelist" && method === "POST") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        requests.push({ url, method, body });
        return response({ id: "user-2", ...body, enabled: true }, 201);
      }
      if (url === "/api/v1/user-whitelist/user-1" && method === "DELETE") {
        requests.push({ url, method, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
        return response({}, 204);
      }
      return response({}, 404);
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    vi.spyOn(window, "prompt").mockReturnValue("服务账号已下线");
    const user = userEvent.setup();
    render(<UserWhitelistPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("tri-model-gw")).toBeInTheDocument();
    expect(screen.getByText("AI 模型网关服务账号")).toBeInTheDocument();
    expect(screen.getByText(/敏感内容命中、远程会话回传、浏览器访问、sudo 与凭据告警不会被抑制/)).toBeInTheDocument();

    await user.type(screen.getByLabelText("账号名称"), "tri-model-gw-2");
    await user.type(screen.getByLabelText("账号说明"), "备用网关");
    await user.type(screen.getByLabelText("加入原因"), "双机网关");
    await user.click(screen.getByRole("button", { name: "添加用户白名单" }));
    await waitFor(() => {
      expect(requests[0]).toEqual({
        url: "/api/v1/user-whitelist",
        method: "POST",
        body: { username: "tri-model-gw-2", label: "备用网关", reason: "双机网关" }
      });
    });

    await user.click(screen.getByRole("button", { name: "删除 tri-model-gw" }));
    await waitFor(() => {
      expect(requests[1]).toEqual({
        url: "/api/v1/user-whitelist/user-1",
        method: "DELETE",
        body: { reason: "服务账号已下线" }
      });
    });
  });

  it("rejects wildcard usernames before submitting", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(response({ entries: [] }));
    const user = userEvent.setup();
    render(<UserWhitelistPage onSignedOut={vi.fn()} />);
    await screen.findByText("尚未配置用户白名单。");
    await user.type(screen.getByLabelText("账号名称"), "tri-*");
    await user.type(screen.getByLabelText("加入原因"), "test");
    await user.click(screen.getByRole("button", { name: "添加用户白名单" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("只允许字母、数字");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
