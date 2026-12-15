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
    fetchMock.mockImplementation(() => jsonResponse({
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
    }));

    const user = userEvent.setup();
    render(<ContentFindingsPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("hmac:9f2a")).toBeInTheDocument();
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
        return jsonResponse({ bundle: posted }, 201);
      }
      return jsonResponse({}, 404);
    });

    const digestA = "a".repeat(64);
    const digestB = "b".repeat(64);
    const bundleFile = digestFile(JSON.stringify({
      version: "2026.12",
      key_id: "key-01",
      signature: "signed-manifest",
      digests: [`hmac-sha256:${digestA}`, digestB],
      body: "THIS FIELD MUST NEVER BE READ AS CONTENT"
    }));
    const user = userEvent.setup();
    render(<FingerprintsPage onSignedOut={vi.fn()} />);

    expect(await screen.findByText("2026.12")).toBeInTheDocument();
    const input = screen.getByLabelText("指纹 JSON 文件");
    await user.upload(input, bundleFile);
    const preview = await screen.findByLabelText("指纹包校验信息");
    expect(within(preview).getByText("key-01")).toBeInTheDocument();
    expect(within(preview).getByText("2")).toBeInTheDocument();
    expect(within(preview).getByText(/文件中包含签名/)).toBeInTheDocument();

    const computedDigest = within(preview).getByText(/^[a-f0-9]{64}$/);
    expect(computedDigest).toBeInTheDocument();
    expect(screen.queryByText(/THIS FIELD MUST NEVER/)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText("指纹导入原因"), "Chip design owner approved");
    await user.click(screen.getByRole("button", { name: "导入摘要指纹包" }));
    expect(await screen.findByText(/已导入/)).toBeInTheDocument();
    await waitFor(() => expect(posted).not.toBeNull());
    expect(posted).toMatchObject({
      version: "2026.12",
      key_id: "key-01",
      digests: [digestA, digestB],
      reason: "Chip design owner approved"
    });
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
            digests: ["plaintext-is-not-a-digest"]
          }))
        ]
      }
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("64 位十六进制");
  });

  it("shows retention failures and verifies archive integrity", async () => {
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/archives/status") {
        return jsonResponse({
          status: {
            online_start: "2026-11-16T00:00:00Z",
            online_end: "2026-12-15T00:00:00Z",
            archive_start: "2026-06-19T00:00:00Z",
            archive_end: "2026-11-15T00:00:00Z",
            segments_verified: 12,
            segments_failed: 1,
            failures: ["segment 2026-11-08 checksum mismatch"],
            last_rollover_at: "2026-12-15T01:00:00Z",
            last_verified_at: "2026-12-15T01:05:00Z",
            next_run_at: "2026-12-16T01:00:00Z",
            dry_run: true
          }
        });
      }
      if (url === "/api/v1/archives/verify" && init?.method === "POST") {
        return jsonResponse({
          verified: true,
          checked: 13,
          message: "归档完整性校验通过",
          checked_at: "2026-12-15T02:00:00Z"
        });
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
    expect(screen.getByText(/检查 13 个段/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/archives/verify",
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
    await user.click(screen.getByRole("button", { name: "仅内容命中" }));
    expect(screen.getByText(/credential/)).toBeInTheDocument();
    expect(screen.queryByText("sudo 账号盘点")).not.toBeInTheDocument();
  });
});
