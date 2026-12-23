import { ChangeEvent, FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api } from "./api";
import { CloseIcon, RefreshIcon, ShieldIcon } from "./icons";
import { eventAttributes, eventKindLabel, flattenEvents } from "./normalize";
import { useDialogFocus } from "./useDialogFocus";
import type {
  ArchiveVerification,
  ContentFinding,
  Device,
  EventRecord,
  FingerprintBundle,
  FingerprintImport,
  RetentionStatus
} from "./types";

const SAFE_EVIDENCE_KEYS = new Set([
  "account",
  "actor",
  "audit_level",
  "browser",
  "browser_event_id",
  "bytes_out_delta",
  "bytes_out_total",
  "checked",
  "collected_at",
  "connection_confirmed",
  "content_class",
  "content_type",
  "content_visibility",
  "decision_basis",
  "destination",
  "destination_domain",
  "destination_ip",
  "destination_port",
  "domain_enrichment",
  "domain_source",
  "device_id",
  "event_id",
  "failed",
  "file_name",
  "file_names",
  "file_size_bytes",
  "file_sizes_bytes",
  "file_transfer_confirmed",
  "fingerprint_key_id",
  "first_seen_at",
  "hostname",
  "gateway_correlation",
  "gateway_action",
  "kind",
  "last_seen_at",
  "masked_hash",
  "match_count",
  "occurrence_count",
  "observed_at",
  "page_title",
  "pid",
  "protocol",
  "proxy_domains",
  "proxy_transport",
  "process",
  "program_name",
  "rdp_display",
  "remote_computer",
  "rule_ids",
  "severity",
  "session_id",
  "source",
  "socket_state",
  "source_path",
  "transfer_direction",
  "transfer_evidence",
  "tool",
  "transfer_args",
  "transfer_process",
  "tab_id",
  "url",
  "url_event_id",
  "url_source",
  "url_visibility",
  "window_id",
  "visibility"
]);

export function sanitizeEvidence(
  input: unknown,
  depth = 0
): Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input) || depth > 3) return {};
  const safe: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    if (!SAFE_EVIDENCE_KEYS.has(key)) continue;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean" || value === null) {
      safe[key] = value;
    } else if (Array.isArray(value)) {
      safe[key] = value.filter((entry) => typeof entry === "string" || typeof entry === "number").slice(0, 50);
    } else if (typeof value === "object") {
      const nested = sanitizeEvidence(value, depth + 1);
      if (Object.keys(nested).length > 0) safe[key] = nested;
    }
  }
  return safe;
}

function displayTime(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  }).format(date);
}

function handleAuthError(reason: unknown, onSignedOut: () => void): boolean {
  if (reason instanceof ApiError && reason.status === 401) {
    onSignedOut();
    return true;
  }
  return false;
}

function listFrom<T>(
  payload: T[] | { bundles?: T[]; items?: T[] } | null | undefined
): T[] {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return [];
  const value = payload as { bundles?: T[]; items?: T[] };
  return Array.isArray(value.bundles) ? value.bundles : Array.isArray(value.items) ? value.items : [];
}

function stringList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).filter(Boolean);
  if (typeof value === "string" && value.trim()) {
    return value.split(/[|,]/).map((entry) => entry.trim()).filter(Boolean);
  }
  return [];
}

export function contentFindingFor(
  event: EventRecord,
  devices: Device[] = []
): ContentFinding {
  const content = event.content || event.content_evidence || {};
  const attributes = eventAttributes(event);
  const device = devices.find((entry) => (entry.device_id || entry.id) === event.device_id);
  const ruleIds = stringList(content.rule_ids).concat(stringList(attributes.rule_ids));
  return {
    id: event.event_id || event.id || `${event.device_id || "device"}:${event.collected_at || ""}`,
    deviceId: event.device_id || device?.device_id || device?.id || "",
    hostname: event.hostname || device?.hostname || event.device_id?.slice(0, 8) || "未知",
    collectedAt: event.collected_at || event.received_at,
    account: event.actor?.username || attributes.account || attributes.actor,
    process: event.process?.executable || attributes.process,
    destination: event.flow?.domain || event.flow?.destination_ip || attributes.destination,
    contentClass: String(
      content.content_class ||
      content.content_type ||
      attributes.content_class ||
      attributes.content_type ||
      "敏感内容"
    ),
    ruleIds: [...new Set(ruleIds)],
    matchCount: Number(content.match_count ?? attributes.match_count ?? 1) || 1,
    maskedHash: String(content.masked_hash || attributes.masked_hash || "—"),
    visibility: String(content.visibility || attributes.content_visibility || attributes.visibility || "scanned"),
    fingerprintKeyId: content.fingerprint_key_id || attributes.fingerprint_key_id,
    attributes
  };
}

const classLabels: Record<string, string> = {
  credential: "凭据 / 密钥",
  secrets: "凭据 / 密钥",
  source_code: "源代码",
  code: "源代码",
  chip_research: "芯片研发资料",
  chip: "芯片研发资料",
  fingerprint: "指纹命中"
};

function contentClassLabel(value: string) {
  return classLabels[value.toLowerCase()] || value;
}

function contentEvidence(finding: ContentFinding): Record<string, unknown> {
  return sanitizeEvidence({
    event_id: finding.id,
    device_id: finding.deviceId,
    hostname: finding.hostname,
    collected_at: finding.collectedAt,
    account: finding.account,
    process: finding.process,
    destination: finding.destination,
    content_type: finding.contentClass,
    rule_ids: finding.ruleIds,
    match_count: finding.matchCount,
    masked_hash: finding.maskedHash,
    content_visibility: finding.visibility,
    fingerprint_key_id: finding.fingerprintKeyId
  });
}

export function ContentFindingsPage({
  devices = [],
  onSignedOut
}: {
  devices?: Device[];
  onSignedOut: () => void;
}) {
  const [findings, setFindings] = useState<ContentFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [classFilter, setClassFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<ContentFinding | null>(null);
  const evidenceRef = useDialogFocus<HTMLElement>(Boolean(selected), () => setSelected(null));

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const payload = await api.events(500, undefined, "content.match");
      setFindings(
        flattenEvents(payload)
          .filter((event) => event.kind === "content.match")
          .map((event) => contentFindingFor(event, devices))
          .sort((left, right) => Date.parse(right.collectedAt || "") - Date.parse(left.collectedAt || ""))
      );
    } catch (reason) {
      if (!handleAuthError(reason, onSignedOut)) {
        setError(reason instanceof Error ? reason.message : "无法加载内容审计结果");
      }
    } finally {
      setLoading(false);
    }
  }, [devices, onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  const classes = useMemo(
    () => [...new Set(findings.map((finding) => finding.contentClass))].sort(),
    [findings]
  );
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (classFilter !== "all" && finding.contentClass !== classFilter) return false;
      if (!needle) return true;
      return [
        finding.hostname,
        finding.account,
        finding.process,
        finding.destination,
        finding.contentClass,
        finding.ruleIds.join(" "),
        finding.maskedHash
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [classFilter, findings, query]);

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">CONTENT EVIDENCE</p>
          <h1>内容审计</h1>
          <p className="page-subtitle">
            仅展示外发检测得到的规则、内容类型与掩码摘要，平台不保存或展示正文和秘密片段。
          </p>
        </div>
        <button
          aria-label="刷新内容审计"
          className="secondary-button"
          disabled={loading}
          onClick={() => void load()}
          type="button"
        >
          <RefreshIcon />
          刷新
        </button>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">MASKED FINDINGS</span>
            <h2>敏感内容命中</h2>
          </div>
          <label className="search-box">
            <span className="sr-only">筛选内容命中</span>
            <input
              aria-label="筛选内容命中"
              onChange={(event) => setQuery(event.target.value)}
              placeholder="服务器、账号、进程、规则或摘要"
              value={query}
            />
          </label>
        </div>
        <div className="filter-tabs" aria-label="内容类型筛选">
          <button
            className={`filter-tab ${classFilter === "all" ? "active" : ""}`}
            onClick={() => setClassFilter("all")}
            type="button"
          >
            全部类型
          </button>
          {classes.map((value) => (
            <button
              className={`filter-tab ${classFilter === value ? "active" : ""}`}
              key={value}
              onClick={() => setClassFilter(value)}
              type="button"
            >
              {contentClassLabel(value)}
            </button>
          ))}
        </div>
        {loading ? (
          <div className="operations-loading">正在加载内容审计结果...</div>
        ) : visible.length === 0 ? (
          <div className="table-empty">当前筛选条件下没有内容命中。</div>
        ) : (
          <div className="operations-table-wrap">
            <table className="event-table operations-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>服务器</th>
                  <th>账号 / 进程</th>
                  <th>外发目的地</th>
                  <th>内容类型</th>
                  <th>规则与掩码摘要</th>
                  <th>证据</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((finding) => (
                  <tr key={finding.id}>
                    <td><time dateTime={finding.collectedAt}>{displayTime(finding.collectedAt)}</time></td>
                    <td>{finding.hostname}</td>
                    <td>
                      <strong>{finding.account || "—"}</strong>
                      <small className="cell-subline">{finding.process || "—"}</small>
                    </td>
                    <td>{finding.destination || "未知"}</td>
                    <td><span className="policy-type">{contentClassLabel(finding.contentClass)}</span></td>
                    <td>
                      <code className="policy-value">{finding.ruleIds.join(", ") || "规则已命中"}</code>
                      <small className="cell-subline">{finding.maskedHash}</small>
                    </td>
                    <td>
                      <button
                        aria-label={`查看 ${finding.hostname} 的内容证据`}
                        className="secondary-button compact"
                        onClick={() => setSelected(finding)}
                        type="button"
                      >
                        查看
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selected ? (
        <div className="evidence-backdrop" role="presentation" onMouseDown={(event) => {
          if (event.target === event.currentTarget) setSelected(null);
        }}>
          <aside
            aria-label="内容匹配证据"
            aria-modal="true"
            className="evidence-drawer"
            ref={evidenceRef}
            role="dialog"
            tabIndex={-1}
          >
            <div className="evidence-heading">
              <div>
                <span className="panel-kicker">MASKED CONTENT EVIDENCE</span>
                <h2>{contentClassLabel(selected.contentClass)}</h2>
              </div>
              <button aria-label="关闭内容证据" className="modal-close" onClick={() => setSelected(null)} type="button">
                <CloseIcon />
              </button>
            </div>
            <div className="evidence-summary">
              <ShieldIcon />
              <div>
                <span>检测结果</span>
                <strong>{selected.matchCount} 处命中</strong>
              </div>
            </div>
            <h3>脱敏证据</h3>
            <pre>{JSON.stringify(contentEvidence(selected), null, 2)}</pre>
          </aside>
        </div>
      ) : null}
    </div>
  );
}

function bundleFrom(payload: FingerprintBundle | { bundle?: FingerprintBundle }): FingerprintBundle | null {
  if ("bundle" in payload && payload.bundle) return payload.bundle;
  if ("version" in payload) return payload;
  return null;
}

async function sha256File(bytes: Uint8Array): Promise<string> {
  const view = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  const digest = await crypto.subtle.digest("SHA-256", view);
  return [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, "0")).join("");
}

async function readFileBytes(file: File): Promise<Uint8Array> {
  if (typeof file.arrayBuffer === "function") {
    return new Uint8Array(await file.arrayBuffer());
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("无法读取所选指纹文件。"));
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) resolve(new Uint8Array(reader.result));
      else reject(new Error("无法读取所选指纹文件。"));
    };
    reader.readAsArrayBuffer(file);
  });
}

type FingerprintPreview = FingerprintImport & { file_sha256: string };

const FINGERPRINT_ALGORITHM = "hmac-sha256-cdc-v1";
const FINGERPRINT_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FINGERPRINT_RFC3339 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function validEd25519Signature(value: string): boolean {
  try {
    return atob(value).length === 64;
  } catch {
    return false;
  }
}

function parseDigestBundle(bytes: Uint8Array): FingerprintImport {
  if (bytes.byteLength > 2 * 1024 * 1024) throw new Error("指纹文件不能超过 2 MiB。");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("指纹文件必须是有效的 JSON。");
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("指纹文件结构无效。");
  const record = raw as Record<string, unknown>;
  const allowed = new Set(["version", "key_id", "algorithm", "issued_at", "digests", "signature"]);
  if (Object.keys(record).some((key) => !allowed.has(key))) {
    throw new Error("指纹文件包含协议不支持的字段。");
  }
  if (typeof record.version !== "string" || !FINGERPRINT_IDENTIFIER.test(record.version)) {
    throw new Error("version 必须是 1–64 位标识符。");
  }
  if (typeof record.key_id !== "string" || !FINGERPRINT_IDENTIFIER.test(record.key_id)) {
    throw new Error("key_id 必须是 1–64 位标识符。");
  }
  if (record.algorithm !== FINGERPRINT_ALGORITHM) {
    throw new Error(`algorithm 必须是 ${FINGERPRINT_ALGORITHM}。`);
  }
  if (
    typeof record.issued_at !== "string" ||
    !FINGERPRINT_RFC3339.test(record.issued_at) ||
    Number.isNaN(Date.parse(record.issued_at))
  ) {
    throw new Error("issued_at 必须是有效的 RFC 3339 时间。");
  }
  if (typeof record.signature !== "string" || !validEd25519Signature(record.signature)) {
    throw new Error("signature 必须是 Base64 编码的 Ed25519 签名。");
  }
  if (!Array.isArray(record.digests) || record.digests.length === 0 || record.digests.length > 100000) {
    throw new Error("指纹文件必须包含 1–100000 条摘要。");
  }
  const digests = record.digests.map((entry) => {
    if (typeof entry !== "string" || !/^[0-9a-f]{64}$/.test(entry)) {
      throw new Error("每个指纹都必须是 64 位小写十六进制 HMAC-SHA-256 摘要。");
    }
    return entry;
  });
  if (new Set(digests).size !== digests.length) throw new Error("指纹文件中存在重复摘要。");
  return {
    version: record.version,
    key_id: record.key_id,
    algorithm: FINGERPRINT_ALGORITHM,
    issued_at: record.issued_at,
    signature: record.signature,
    digests
  };
}

export function FingerprintsPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [bundles, setBundles] = useState<FingerprintBundle[]>([]);
  const [loading, setLoading] = useState(true);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [preview, setPreview] = useState<FingerprintPreview | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setBundles(listFrom(await api.fingerprints()));
    } catch (reasonValue) {
      if (!handleAuthError(reasonValue, onSignedOut)) {
        setError(reasonValue instanceof Error ? reasonValue.message : "无法加载指纹库状态");
      }
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  async function chooseFile(event: ChangeEvent<HTMLInputElement>) {
    setError("");
    setNotice("");
    setPreview(null);
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const bytes = await readFileBytes(file);
      const parsed = parseDigestBundle(bytes);
      setPreview({ ...parsed, file_sha256: await sha256File(bytes) });
    } catch (reasonValue) {
      setError(reasonValue instanceof Error ? reasonValue.message : "无法读取指纹文件");
      event.target.value = "";
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!preview) {
      setError("请选择通过本地校验的签名指纹文件。");
      return;
    }
    setImporting(true);
    setError("");
    setNotice("");
    try {
      const response = await api.importFingerprintBundle({
        version: preview.version,
        key_id: preview.key_id,
        algorithm: preview.algorithm,
        issued_at: preview.issued_at,
        signature: preview.signature,
        digests: preview.digests
      });
      const imported = bundleFrom(response);
      setNotice(`指纹包 ${imported?.version || preview.version} 已导入，摘要文件未被回显。`);
      setPreview(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      await load();
    } catch (reasonValue) {
      if (!handleAuthError(reasonValue, onSignedOut)) {
        setError(reasonValue instanceof Error ? reasonValue.message : "导入指纹包失败");
      }
    } finally {
      setImporting(false);
    }
  }

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">DIGEST FINGERPRINTS</p>
          <h1>指纹库</h1>
          <p className="page-subtitle">
            仅导入不可逆的 HMAC-SHA-256 分块摘要。浏览器只读取摘要清单并在本地计算文件 SHA-256，不上传原始业务文件。
          </p>
        </div>
        <button
          aria-label="刷新指纹库"
          className="secondary-button"
          disabled={loading}
          onClick={() => void load()}
          type="button"
        >
          <RefreshIcon />
          刷新
        </button>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {notice ? <div className="banner banner--success" role="status">{notice}</div> : null}

      <section className="panel operations-form-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">IMPORT SIGNED DIGESTS</span>
            <h2>导入指纹包</h2>
          </div>
        </div>
        <form className="fingerprint-import-form" onSubmit={(event) => void submit(event)}>
          <label className="field">
            <span>指纹 JSON 文件</span>
            <input
              aria-label="指纹 JSON 文件"
              accept=".json,application/json"
              onChange={(event) => void chooseFile(event)}
              ref={fileInputRef}
              type="file"
            />
          </label>
          {preview ? (
            <dl className="fingerprint-preview" aria-label="指纹包校验信息">
              <div><dt>版本</dt><dd>{preview.version}</dd></div>
              <div><dt>密钥 ID</dt><dd>{preview.key_id}</dd></div>
              <div><dt>摘要数量</dt><dd>{preview.digests.length}</dd></div>
              <div><dt>文件 SHA-256</dt><dd><code>{preview.file_sha256}</code></dd></div>
              <div><dt>签名</dt><dd>Ed25519 签名格式有效，待服务端校验</dd></div>
            </dl>
          ) : null}
          <button className="primary-button primary-button--compact" disabled={!preview || importing} type="submit">
            {importing ? "正在校验并导入..." : "导入摘要指纹包"}
          </button>
        </form>
      </section>

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">ACTIVE BUNDLES</span>
            <h2>已登记指纹包</h2>
          </div>
          <span className="count-badge">{bundles.length} 个</span>
        </div>
        {loading ? (
          <div className="operations-loading">正在加载指纹库...</div>
        ) : bundles.length === 0 ? (
          <div className="table-empty">尚未导入指纹包。内置凭据和内容规则不依赖指纹库，仍可正常工作。</div>
        ) : (
          <div className="operations-table-wrap">
            <table className="event-table operations-table">
              <thead>
                <tr>
                  <th>版本</th>
                  <th>密钥 ID</th>
                  <th>摘要数量</th>
                  <th>状态</th>
                  <th>文件 SHA-256</th>
                  <th>导入人 / 时间</th>
                </tr>
              </thead>
              <tbody>
                {bundles.map((bundle) => (
                  <tr key={bundle.id || `${bundle.version}:${bundle.key_id}`}>
                    <td><strong>{bundle.version}</strong></td>
                    <td><code className="policy-value">{bundle.key_id}</code></td>
                    <td>{bundle.digest_count ?? "—"}</td>
                    <td><span className="policy-type">{bundle.status || "已导入"}</span></td>
                    <td><code className="hash-text">{bundle.payload_sha256 || bundle.sha256 || "—"}</code></td>
                    <td>
                      {bundle.imported_by || bundle.created_by || "—"}
                      <small className="cell-subline">{displayTime(bundle.imported_at || bundle.created_at)}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function normalizeRetention(
  payload:
    | RetentionStatus
    | { status?: RetentionStatus; retention?: RetentionStatus; archive?: RetentionStatus; metrics?: RetentionStatus }
): RetentionStatus {
  if ("status" in payload && payload.status) return payload.status;
  if ("retention" in payload && payload.retention) return payload.retention;
  if ("archive" in payload && payload.archive) return payload.archive;
  if ("metrics" in payload && payload.metrics) return payload.metrics;
  const raw = payload as RetentionStatus & {
    oldest_online?: string;
    newest_online?: string;
    segments?: number;
    last_seen_archived_at?: string;
  };
  const lastRun = raw.last_run as {
    started_at?: string;
    finished_at?: string;
    dry_run?: boolean;
    error?: string;
    status?: string;
  } | undefined;
  const verified = typeof raw.segments === "number"
    ? Math.max(0, raw.segments - Number(raw.unverified_segments || 0))
    : raw.segments_verified;
  const failures = raw.failures?.length
    ? raw.failures
    : lastRun?.error
      ? [lastRun.error]
      : [];
  return {
    ...raw,
    online_start: raw.online_start || raw.oldest_online,
    online_end: raw.online_end || raw.newest_online,
    archive_start: raw.archive_start,
    archive_end: raw.archive_end || raw.last_seen_archived_at,
    segments_verified: verified,
    segments_failed: raw.segments_failed ?? Number(raw.unverified_segments || 0),
    last_rollover_at: raw.last_rollover_at || lastRun?.finished_at || lastRun?.started_at,
    last_verified_at: raw.last_verified_at,
    dry_run: raw.dry_run ?? lastRun?.dry_run ?? false,
    failures
  };
}

function dateRange(start?: string, end?: string) {
  if (!start && !end) return "等待首次归档统计";
  return `${displayTime(start)} — ${displayTime(end)}`;
}

export function RetentionPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [status, setStatus] = useState<RetentionStatus | null>(null);
  const [verification, setVerification] = useState<ArchiveVerification | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [statusPayload, segmentPayload] = await Promise.all([
        api.archiveStatus(),
        api.archiveSegments()
      ]);
      const normalized = normalizeRetention(statusPayload);
      const segments = Array.isArray(segmentPayload.segments) ? segmentPayload.segments : [];
      const starts = segments
        .map((segment) => segment.first_collected_at)
        .filter((value): value is string => Boolean(value))
        .sort();
      const ends = segments
        .map((segment) => segment.last_collected_at)
        .filter((value): value is string => Boolean(value))
        .sort();
      setStatus({
        ...normalized,
        archive_start: normalized.archive_start || starts[0],
        archive_end: normalized.archive_end || ends[ends.length - 1]
      });
    } catch (reason) {
      if (!handleAuthError(reason, onSignedOut)) {
        setError(reason instanceof Error ? reason.message : "无法加载归档与保留状态");
      }
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  async function verify() {
    setVerifying(true);
    setError("");
    try {
      const result = await api.verifyArchive();
      setVerification(result);
      await load();
    } catch (reason) {
      if (!handleAuthError(reason, onSignedOut)) {
        setError(reason instanceof Error ? reason.message : "归档完整性校验失败");
      }
    } finally {
      setVerifying(false);
    }
  }

  const failed = Number(status?.segments_failed || 0);
  const healthy = !failed && !(status?.failures || []).length;
  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">RETENTION & ARCHIVE</p>
          <h1>归档与保留</h1>
          <p className="page-subtitle">
            事件在线可检索 30 天，加密并签名归档保留至第 180 天。归档通过回读和数量校验后才会清理在线记录。
          </p>
        </div>
        <div className="hero-actions">
          <button
            aria-label="刷新归档状态"
            className="secondary-button"
            disabled={loading}
            onClick={() => void load()}
            type="button"
          >
            <RefreshIcon />
            刷新
          </button>
          <button
            className="primary-button primary-button--compact"
            disabled={verifying}
            onClick={() => void verify()}
            type="button"
          >
            {verifying ? "正在校验..." : "校验归档完整性"}
          </button>
        </div>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {verification ? (
        <div className={`banner ${verification.verified ? "banner--success" : "banner--error"}`} role="status">
          {verification.message || (verification.verified ? "归档完整性校验通过" : "归档完整性校验失败")}
          {typeof verification.checked === "number" ? `，检查 ${verification.checked} 个段` : ""}
          {verification.checked_at ? `，${displayTime(verification.checked_at)}` : ""}
        </div>
      ) : null}

      <section className="metric-grid retention-metrics" aria-label="保留策略指标">
        <article className="metric-card metric-card--blue">
          <div className="metric-icon"><ShieldIcon /></div>
          <div>
            <span className="metric-label">在线检索窗口</span>
            <strong className="metric-value">30 天</strong>
            <p>{dateRange(status?.online_start, status?.online_end)}</p>
          </div>
        </article>
        <article className="metric-card metric-card--violet">
          <div className="metric-icon"><ShieldIcon /></div>
          <div>
            <span className="metric-label">归档保留上限</span>
            <strong className="metric-value">180 天</strong>
            <p>{dateRange(status?.archive_start, status?.archive_end)}</p>
          </div>
        </article>
        <article className={`metric-card ${healthy ? "metric-card--green" : "metric-card--amber"}`}>
          <div className="metric-icon"><ShieldIcon /></div>
          <div>
            <span className="metric-label">归档段状态</span>
            <strong className="metric-value">{failed ? `${failed} 异常` : "完整"}</strong>
            <p>已核验 {status?.segments_verified ?? 0} 个段，失败 {failed} 个</p>
          </div>
        </article>
        <article className="metric-card metric-card--blue">
          <div className="metric-icon"><RefreshIcon /></div>
          <div>
            <span className="metric-label">最近滚动归档</span>
            <strong className="metric-value metric-value--date">{displayTime(status?.last_rollover_at)}</strong>
            <p>下次任务：{displayTime(status?.next_run_at)}</p>
          </div>
        </article>
      </section>

      {status?.dry_run ? (
        <div className="banner banner--info" role="status">当前为演练模式：会生成校验报告，但不会删除在线事件。</div>
      ) : null}
      {status?.failures?.length ? (
        <section className="panel operations-table-panel" aria-label="归档失败列表">
          <div className="panel-heading">
            <div>
              <span className="panel-kicker">ARCHIVE FAILURES</span>
              <h2>需要处理的归档异常</h2>
            </div>
          </div>
          <ul className="retention-failures">
            {status.failures.map((failure) => <li key={failure}>{failure}</li>)}
          </ul>
        </section>
      ) : null}

      <section className="panel retention-detail-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">INTEGRITY TIMELINE</span>
            <h2>最近校验与归档信息</h2>
          </div>
        </div>
        <dl className="fingerprint-preview">
          <div><dt>最近完整性校验</dt><dd>{displayTime(status?.last_verified_at)}</dd></div>
          <div><dt>最近滚动归档</dt><dd>{displayTime(status?.last_rollover_at)}</dd></div>
          <div><dt>下次计划任务</dt><dd>{displayTime(status?.next_run_at)}</dd></div>
          <div><dt>当前模式</dt><dd>{status?.dry_run ? "演练，不清理在线数据" : "正式归档并清理过期在线数据"}</dd></div>
        </dl>
      </section>
    </div>
  );
}
