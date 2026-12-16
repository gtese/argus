import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { ContentFindingsPage, FingerprintsPage, RetentionPage, sanitizeEvidence } from "./Evidence";
import { AlertsPage } from "./Operations";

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

function digestFile(content: string, name = "bundle.json"): File {
  return new File([content], name, { type: "application/json" });
}

describe("content evidence and retention views", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("allowlists evidence fields and strips raw content", () => {
    const safe = sanitizeEvidence({
      content_type: "credential",
      masked_hash: "hmac:1234",
      rule_ids: ["private-key"],
      body: "TOP-SECRET-BODY",
      raw_payload: "MORE-SECRET",
      nested: { snippet: "SECRET-SNIPPET", destination_ip: "203.0.113.9" }
    });
    expect(safe).toEqual({
      content_type: "credential",
      masked_hash: "hmac:1234",
      rule_ids: ["private-key"]
    });
    expect(JSON.stringify(safe)).not.toContain("SECRET");
  });

  it("filters masked content findings and never renders raw or secret fields", async () => {
    const fetchMock = vi.mocked(fetch);
    let requestedUrl = "";
    fetchMock.mockImplementation((input) => {
      requestedUrl = String(input);
      return jsonResponse({
      events: [
        {
          event: {
            event_id: "evt-1",
            device_id: "dev-1",
            kind: "content.match",
            collected_at: "2026-12-15T10:00:00Z",
            actor: { username: "alice" },
            process: { executable: "/usr/bin/curl" },
            flow: { domain: "upload.example", destination_ip: "203.0.113.10" },
            content: {
              content_type: "credential",
              rule_ids: ["private-key", "api-token"],
              match_count: 2,
              masked_hash: "hmac:9f2a",
              visibility: "scanned",
              raw_body: "TOP-SECRET-BODY"
            },
            attributes: { secret: "DO-NOT-RENDER" }
          }
        },
        {
          event: {
            event_id: "evt-2",
            device_id: "dev-1",
            kind: "content.match",
            collected_at: "2026-12-15T09:59:00Z",
            actor: { username: "bob" },
            process: { executable: "/usr/bin/git" },
            content: {
              content_type: "source_code",
              rule_ids: ["source-pattern"],
              match_count: 1,
              masked_hash: "hmac:1a2b",
              visibility: "scanned"
            }
          }
        }
      ]
    });
    });

    const user = userEvent.setup();
    render(<ContentFindingsPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("hmac:9f2a")).toBeInTheDocument();
    expect(requestedUrl).toBe("/api/v1/events?limit=500&kind=content.match");
    expect(screen.getByText("hmac:1a2b")).toBeInTheDocument();
    expect(screen.getByText("private-key, api-token")).toBeInTheDocument();
    expect(screen.queryByText(/TOP-SECRET-BODY/)).not.toBeInTheDocument();
    expect(screen.queryByText(/DO-NOT-RENDER/)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "源代码" }));
    expect(screen.getByText("hmac:1a2b")).toBeInTheDocument();
    expect(screen.queryByText("hmac:9f2a")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "全部类型" }));
    const viewButtons = screen.getAllByRole("button", { name: /查看/ });
    await user.click(viewButtons[0]);
    const drawer = await screen.findByRole("dialog", { name: "内容匹配证据" });
    expect(within(drawer).getByText(/hmac:9f2a/)).toBeInTheDocument();
    expect(within(drawer).queryByText(/TOP-SECRET-BODY/)).not.toBeInTheDocument();
  });

  it("renders content alerts with masked evidence only", async () => {
    vi.mocked(fetch).mockImplementation(() => jsonResponse({
      alerts: [
        {
          id: "alert-content-1",
          status: "open",
          kind: "content.match",
          title: "敏感内容外发",
          summary: "检测到凭据类内容进入外发路径，正文未保存。",
          occurrence_count: 1,
          evidence: {
            content_type: "credential",
            rule_ids: ["api-token"],
            masked_hash: "hmac:beef",
            body: "RAW-SECRET-BODY"
          }
        }
      ]
    }));
    const user = userEvent.setup();
    render(<AlertsPage devices={[]} onSignedOut={vi.fn()} />);

    expect(await screen.findByRole("heading", { name: "敏感内容外发" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "查看证据" }));
    const drawer = screen.getByRole("dialog", { name: "告警证据" });
    expect(within(drawer).getByText(/hmac:beef/)).toBeInTheDocument();
    expect(within(drawer).queryByText(/RAW-SECRET-BODY/)).not.toBeInTheDocument();
  });

  it("imports a digest-only fingerprint bundle and reports the computed file digest", async () => {
    const fetchMock = vi.mocked(fetch);
    let posted: Record<string, unknown> | null = null;
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/fingerprints") {
        return jsonResponse({
          bundles: [
            {
              id: "bundle-1",
              version: "2026.12",
              key_id: "key-01",
              sha256: "abc123",
              digest_count: 2,
              status: "active"
            }
          ]
        });
      }
      if (url === "/api/v1/fingerprints/import" && init?.method === "POST") {
        posted = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: "bundle-2",
          version: "2026.12.15.1",
          key_id: "fp-key-01",
          algorithm: "hmac-sha256-cdc-v1",
          issued_at: "2026-12-15T10:00:00Z",
          digest_count: 2
        }, 201);
      }
      return jsonResponse({}, 404);
    });

    const digestA = "a".repeat(64);
    const digestB = "b".repeat(64);
    const bundleFile = digestFile(JSON.stringify({
      version: "2026.12.15.1",
      key_id: "fp-key-01",
      algorithm: "hmac-sha256-cdc-v1",
      issued_at: "2026-12-15T10:00:00Z",
      digests: [digestB, digestA],
      signature: "bu8Bwlbv1wC4ug6RHTKPd2IznkBWaT/r5Cn6+7MHzjfLvWZljpz9cqo1s1+ZrOsY50J+p/gJ5FwSnUAtM9NwAg=="
    }));
    const user = userEvent.setup();
    render(<FingerprintsPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("2026.12")).toBeInTheDocument();
    const input = screen.getByLabelText("指纹 JSON 文件");
    await user.upload(input, bundleFile);
    const preview = await screen.findByLabelText("指纹包校验信息");
    expect(within(preview).getByText("fp-key-01")).toBeInTheDocument();
    expect(within(preview).getByText("2")).toBeInTheDocument();
    expect(within(preview).getByText(/Ed25519 签名格式有效/)).toBeInTheDocument();

    const computedDigest = within(preview).getByText(/^[a-f0-9]{64}$/);
    expect(computedDigest).toBeInTheDocument();
    expect(screen.queryByText(/THIS FIELD MUST NEVER/)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "导入摘要指纹包" }));
    expect(await screen.findByText(/已导入/)).toBeInTheDocument();
    await waitFor(() => expect(posted).not.toBeNull());
    expect(posted).toMatchObject({
      version: "2026.12.15.1",
      key_id: "fp-key-01",
      algorithm: "hmac-sha256-cdc-v1",
      issued_at: "2026-12-15T10:00:00Z",
      digests: [digestB, digestA],
      signature: expect.any(String)
    });
    expect(Object.keys(posted || {}).sort()).toEqual([
      "algorithm", "digests", "issued_at", "key_id", "signature", "version"
    ]);
    expect(posted).not.toHaveProperty("reason");
    expect(posted).not.toHaveProperty("filename");
    expect(posted).not.toHaveProperty("sha256");
    expect(posted).not.toHaveProperty("payload_sha256");
    expect(posted).not.toHaveProperty("body");
    expect(posted).not.toHaveProperty("content");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("rejects a fingerprint bundle containing non-digest values", async () => {
    vi.mocked(fetch).mockImplementation(() => jsonResponse({ bundles: [] }));
    const user = userEvent.setup();
    render(<FingerprintsPage onSignedOut={vi.fn()} />);
    await screen.findByText(/尚未导入指纹包/);
    const input = screen.getByLabelText("指纹 JSON 文件");
    fireEvent.change(input, {
      target: {
        files: [
          digestFile(JSON.stringify({
            version: "bad",
            key_id: "k",
            algorithm: "hmac-sha256-cdc-v1",
            issued_at: "2026-12-15T10:00:00Z",
            signature: "bu8Bwlbv1wC4ug6RHTKPd2IznkBWaT/r5Cn6+7MHzjfLvWZljpz9cqo1s1+ZrOsY50J+p/gJ5FwSnUAtM9NwAg==",
            digests: ["plaintext-is-not-a-digest"]
          }))
        ]
      }
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("64 位小写十六进制");
  });

  it("rejects unsigned or protocol-incompatible fingerprint files without rendering secrets", async () => {
    vi.mocked(fetch).mockImplementation(() => jsonResponse({ bundles: [] }));
    const user = userEvent.setup();
    render(<FingerprintsPage onSignedOut={vi.fn()} />);
    await screen.findByText(/尚未导入指纹包/);
    const input = screen.getByLabelText("指纹 JSON 文件");
    fireEvent.change(input, {
      target: {
        files: [
          digestFile(JSON.stringify({
            version: "2026.12.15.2",
            key_id: "fp-key-02",
            algorithm: "hmac-sha256-cdc-v1",
            issued_at: "2026-12-15T10:00:00Z",
            signature: "bu8Bwlbv1wC4ug6RHTKPd2IznkBWaT/r5Cn6+7MHzjfLvWZljpz9cqo1s1+ZrOsY50J+p/gJ5FwSnUAtM9NwAg==",
            digests: ["a".repeat(64)],
            body: "ABSOLUTELY-NOT-A-FINGERPRINT"
          }))
        ]
      }
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("协议不支持的字段");
    expect(screen.queryByText(/ABSOLUTELY-NOT/)).not.toBeInTheDocument();
  });

  it("shows retention failures and verifies archive integrity", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/archive/status") {
        return jsonResponse({
          online_events: 100,
          oldest_online: "2026-11-16T00:00:00Z",
          newest_online: "2026-12-15T00:00:00Z",
          segments: 2,
          archived_events: 500,
          unverified_segments: 1,
          purged_segments: 0,
          last_run: {
            id: 7,
            started_at: "2026-12-15T01:00:00Z",
            finished_at: "2026-12-15T01:01:00Z",
            dry_run: true,
            status: "failed",
            error: "segment 2026-11-08 checksum mismatch"
          }
        });
      }
      if (url === "/api/v1/archive/segments?limit=500") {
        return jsonResponse({ segments: [{ id: "seg-1", file_name: "2026-11-08.zst.enc" }, { id: "seg-2", file_name: "2026-11-09.zst.enc" }] });
      }
      if (url === "/api/v1/archive/seg-1/verify" && init?.method === "POST") {
        return jsonResponse({ id: "seg-1", verified_at: "2026-12-15T02:00:00Z" });
      }
      if (url === "/api/v1/archive/seg-2/verify" && init?.method === "POST") {
        return jsonResponse({ id: "seg-2", verified_at: "2026-12-15T02:00:00Z" });
      }
      return jsonResponse({}, 404);
    });
    const user = userEvent.setup();
    render(<RetentionPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("30 天")).toBeInTheDocument();
    expect(screen.getByText("180 天")).toBeInTheDocument();
    expect(screen.getByText("segment 2026-11-08 checksum mismatch")).toBeInTheDocument();
    expect(screen.getByText(/演练模式/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "校验归档完整性" }));
    expect(await screen.findByText(/归档完整性校验通过/)).toBeInTheDocument();
    expect(screen.getByText(/检查 2 个段/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/archive/seg-1/verify",
      expect.objectContaining({ method: "POST", credentials: "include" })
    );
  });

  it("filters the administrator audit table to content matches", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input) => {
      const url = String(input);
      if (url === "/api/v1/me") return jsonResponse({ username: "admin" });
      if (url === "/api/v1/devices") {
        return jsonResponse({ devices: [{ id: "dev-1", hostname: "trivm110", online: true }] });
      }
      if (url.startsWith("/api/v1/events")) {
        return jsonResponse({
          events: [
            {
              event: {
                event_id: "evt-content",
                device_id: "dev-1",
                kind: "content.match",
                collected_at: "2026-12-15T10:00:00Z",
                content: { content_type: "credential", rule_ids: ["api-token"], masked_hash: "hmac:cafe" }
              }
            },
            {
              event: {
                event_id: "evt-inventory",
                device_id: "dev-1",
                kind: "inventory.sudo",
                collected_at: "2026-12-15T09:59:00Z",
                attributes: { uid_zero_accounts: "root" }
              }
            }
          ]
        });
      }
      return jsonResponse({}, 404);
    });
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "运行态势总览" });
    expect(await screen.findByText("sudo 账号盘点")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "内容命中" }));
    expect(await screen.findByText(/credential/)).toBeInTheDocument();
    expect(screen.queryByText("sudo 账号盘点")).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/events?limit=500&kind=content.match&scope=all",
      expect.objectContaining({ credentials: "include" })
    );
  });
});
