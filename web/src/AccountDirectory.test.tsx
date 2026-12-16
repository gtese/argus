import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AccountDirectoryPage } from "./AccountDirectory";
import type { AccountDirectoryEntry, Device } from "./types";

const devices: Device[] = [
  {
    id: "dev-110",
    hostname: "trivm110.tri.local",
    ip: "172.16.50.110"
  },
  {
    id: "dev-135",
    hostname: "trivm135.tri.local",
    ip: "172.16.50.135"
  }
];

function response(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as Response;
}

function account(
  overrides: Partial<AccountDirectoryEntry> & Pick<AccountDirectoryEntry, "device_id" | "uid" | "username">
): AccountDirectoryEntry {
  return {
    account_source: "local",
    first_seen_at: "2026-12-16T05:00:00Z",
    last_seen_at: "2026-12-16T05:30:00Z",
    ...overrides
  };
}

describe("AccountDirectoryPage", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("shows loading, resolves device names, labels account sources and ignores secret fields", async () => {
    let resolveLoad: (value: Response) => void = () => undefined;
    const pending = new Promise<Response>((resolve) => {
      resolveLoad = resolve;
    });
    vi.mocked(fetch).mockReturnValue(pending);

    render(<AccountDirectoryPage devices={devices} onSignedOut={vi.fn()} />);

    expect(screen.getByRole("status")).toHaveTextContent("正在加载账号目录");
    const adAccount = {
      ...account({
        device_id: "dev-135",
        uid: 1423602104,
        username: "linyiyao",
        account_source: "ad"
      }),
      password_hash: "$6$directory-secret",
      directory_secret: "never-render"
    };
    resolveLoad(
      response({
        accounts: [
          adAccount,
          account({
            device_id: "dev-110",
            uid: 0,
            username: "root",
            account_source: "local"
          }),
          account({
            device_id: "dev-110",
            uid: 1001,
            username: "svc-build",
            account_source: "nss"
          }),
          account({
            device_id: "dev-135",
            uid: 2423602104,
            username: "uid:2423602104",
            account_source: "unknown"
          })
        ]
      })
    );

    const table = await screen.findByRole("table", { name: "账号目录" });
    const adRow = within(table).getByText("linyiyao").closest("tr");
    expect(adRow).not.toBeNull();
    expect(within(adRow as HTMLElement).getByText("1423602104")).toBeInTheDocument();
    expect(within(adRow as HTMLElement).getByText("trivm135.tri.local")).toBeInTheDocument();
    expect(within(adRow as HTMLElement).getByText("AD")).toBeInTheDocument();
    const localRow = within(table).getByText("root").closest("tr");
    expect(localRow).not.toBeNull();
    expect(within(localRow as HTMLElement).getByText("trivm110.tri.local")).toBeInTheDocument();
    expect(within(localRow as HTMLElement).getByText("Local")).toBeInTheDocument();
    expect(within(table).getByText("Local")).toBeInTheDocument();
    expect(within(table).getByText("NSS")).toBeInTheDocument();
    expect(within(table).getByText("Unknown")).toBeInTheDocument();
    expect(screen.queryByText("$6$directory-secret")).not.toBeInTheDocument();
    expect(screen.queryByText("never-render")).not.toBeInTheDocument();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("sends source, device and username-or-UID filters to the directory API", async () => {
    const rows: AccountDirectoryEntry[] = [
      account({
        device_id: "dev-135",
        hostname: "trivm135.tri.local",
        uid: 1423602104,
        username: "linyiyao",
        account_source: "ad"
      }),
      account({
        device_id: "dev-110",
        hostname: "trivm110.tri.local",
        uid: 0,
        username: "root",
        account_source: "local"
      }),
      account({
        device_id: "dev-110",
        hostname: "trivm110.tri.local",
        uid: 1200,
        username: "alice",
        account_source: "ad"
      })
    ];
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation(async (input) => {
      const url = new URL(String(input), "https://sec.tri.local");
      if (url.pathname !== "/api/v1/accounts") return response({}, 404);
      const source = url.searchParams.get("source");
      const device = url.searchParams.get("device_id");
      const search = url.searchParams.get("q")?.toLowerCase();
      return response({
        accounts: rows.filter((row) => {
          if (source && row.account_source !== source) return false;
          if (device && row.device_id !== device) return false;
          if (
            search &&
            !`${row.username} ${row.uid}`.toLowerCase().includes(search)
          ) {
            return false;
          }
          return true;
        })
      });
    });

    const user = userEvent.setup();
    render(<AccountDirectoryPage devices={devices} onSignedOut={vi.fn()} />);

    expect(await screen.findByText("linyiyao")).toBeInTheDocument();
    expect(screen.getByText("root")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("来源"), "ad");
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/accounts?source=ad",
        expect.objectContaining({ credentials: "include" })
      )
    );
    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.queryByText("root")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("服务器"), "dev-110");
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/accounts?source=ad&device_id=dev-110",
        expect.objectContaining({ credentials: "include" })
      )
    );
    await waitFor(() =>
      expect(screen.queryByText("linyiyao")).not.toBeInTheDocument()
    );

    await user.type(screen.getByLabelText("搜索用户名或 UID"), "alice");
    await user.click(screen.getByRole("button", { name: "搜索" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/accounts?source=ad&device_id=dev-110&q=alice",
        expect.objectContaining({ credentials: "include" })
      )
    );
    expect(screen.getByText("alice")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "重置" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/accounts",
        expect.objectContaining({ credentials: "include" })
      )
    );
    expect(screen.getByLabelText("搜索用户名或 UID")).toHaveValue("");
    expect(screen.getByLabelText("来源")).toHaveValue("all");
    expect(screen.getByLabelText("服务器")).toHaveValue("");
    expect(await screen.findByText("root")).toBeInTheDocument();
  });

  it("shows a distinct empty state", async () => {
    vi.mocked(fetch).mockResolvedValue(response({ accounts: [] }));

    render(<AccountDirectoryPage devices={devices} onSignedOut={vi.fn()} />);

    expect(
      await screen.findByText(/尚未发现账号/)
    ).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "账号目录" })).not.toBeInTheDocument();
  });

  it("shows a service error without signing out", async () => {
    const onSignedOut = vi.fn();
    vi.mocked(fetch).mockResolvedValue(
      response({ error: "账号索引暂不可用" }, 503)
    );

    render(<AccountDirectoryPage devices={devices} onSignedOut={onSignedOut} />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "账号索引暂不可用"
    );
    expect(onSignedOut).not.toHaveBeenCalled();
  });

  it("signs out when the session has expired", async () => {
    const onSignedOut = vi.fn();
    vi.mocked(fetch).mockResolvedValue(response({ error: "unauthorized" }, 401));

    render(<AccountDirectoryPage devices={devices} onSignedOut={onSignedOut} />);

    await waitFor(() => expect(onSignedOut).toHaveBeenCalledTimes(1));
  });
});
