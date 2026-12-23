import { KeyboardEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import { CloseIcon, RefreshIcon, ShieldIcon } from "./icons";
import { sanitizeEvidence } from "./Evidence";
import { useDialogFocus } from "./useDialogFocus";
import type { AlertStreamItem } from "./types";

function displayTime(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    fractionalSecondDigits: 3,
    hour12: false
  }).format(date);
}

function severityLabel(value: string) {
  switch (value) {
    case "critical": return "严重";
    case "high": return "高危";
    case "medium": return "中危";
    case "low": return "低危";
    default: return value || "信息";
  }
}

function categoryLabel(value: string) {
  switch (value) {
    case "egress": return "数据外发";
    case "remote_session": return "远程回传";
    case "content": return "内容命中";
    case "client": return "客户端";
    default: return value || "其他";
  }
}

function formatTransferBytes(value: unknown): string {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let amount = bytes;
  let index = 0;
  while (amount >= 1024 && index < units.length) {
    amount /= 1024;
    index += 1;
  }
  return `${amount.toFixed(1)} ${units[index - 1]}`;
}

function returnFileNames(evidence?: Record<string, unknown>): string[] {
  if (!evidence) return [];
  if (Array.isArray(evidence.file_names)) {
    const names = evidence.file_names.map(String).filter(Boolean);
    if (names.length > 0) return names;
  }
  if (typeof evidence.file_names === "string" && evidence.file_names.trim()) {
    return evidence.file_names.split("|").map((value) => value.trim()).filter(Boolean);
  }
  return typeof evidence.file_name === "string" && evidence.file_name.trim()
    ? [evidence.file_name.trim()]
    : [];
}

function returnFileSizes(evidence?: Record<string, unknown>): string[] {
  if (!evidence) return [];
  if (typeof evidence.file_sizes_bytes === "string" && evidence.file_sizes_bytes.trim()) {
    return evidence.file_sizes_bytes.split("|").map((value) => value.trim() ? formatTransferBytes(value) : "未知");
  }
  if (evidence.file_size_bytes !== undefined && evidence.file_size_bytes !== null && evidence.file_size_bytes !== "") {
    return [formatTransferBytes(evidence.file_size_bytes)];
  }
  return [];
}

function transferArguments(evidence?: Record<string, unknown>): string[] {
  const value = evidence?.transfer_args;
  if (Array.isArray(value)) {
    return value.map(String).filter(Boolean);
  }
  if (typeof value !== "string" || !value.trim()) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    if (Array.isArray(parsed)) return parsed.map(String).filter(Boolean);
  } catch {
    return [value];
  }
  return [value];
}

function displayTransferCommand(args: string[]): string {
  return args.map((arg) =>
    /^[A-Za-z0-9_./:@%+=,-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", "'\\''")}'`
  ).join(" ");
}

function proxyDomains(item: AlertStreamItem): string[] {
  const value = item.evidence?.proxy_domains;
  return Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === "string" && entry.length > 0)
    : [];
}

function destinationLabel(item: AlertStreamItem) {
  if (item.destination_domain) {
    return item.destination_domain;
  }
  const domains = proxyDomains(item);
  if (domains.length > 0) {
    return `${domains.join(" / ")} · 网关同期`;
  }
  if (item.destination_ip) {
    return `${item.destination_ip}${item.destination_port ? `:${item.destination_port}` : ""}`;
  }
  return "—";
}

function evidenceNature(item: AlertStreamItem) {
  const gatewayAction = String(item.evidence?.gateway_action || "");
  if (gatewayAction === "allowed") return "连接观测 · 网关已放行";
  if (gatewayAction === "blocked") return "连接观测 · 网关已拒绝";
  if (item.evidence?.decision_basis === "observed_only") return "连接观测 · 非放行结果";
  return item.protocol || item.kind;
}

export function AlertStreamPage({
  onSignedOut,
  category = "",
  eyebrow = "LIVE SECURITY EVENT STREAM",
  heading = "安全告警",
  subtitle = "最新 200 条原始安全告警，按采集时间滚动刷新，不做会话聚合。这里的“观测”表示网络连接证据，不代表防火墙或代理已经放行。",
  emptyText = "当前没有匹配的安全告警记录。"
}: {
  onSignedOut: () => void;
  category?: string;
  eyebrow?: string;
  heading?: string;
  subtitle?: string;
  emptyText?: string;
}) {
  const remoteReturnMode = category === "remote_session";
  const [items, setItems] = useState<AlertStreamItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selectedID, setSelectedID] = useState("");
  const [updatedAt, setUpdatedAt] = useState("");
  const [actionMessage, setActionMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(async (background = false) => {
    if (background) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const payload = await api.alertStream(200, category);
      setItems(Array.isArray(payload.items) ? payload.items.slice(0, 200) : []);
      setUpdatedAt(payload.generated_at || new Date().toISOString());
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setError(reason instanceof Error ? reason.message : "无法加载实时告警流");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [category, onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (paused) return;
    const timer = window.setInterval(() => void load(true), 2_000);
    return () => window.clearInterval(timer);
  }, [load, paused]);

  const visibleItems = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((item) => [
      item.title,
      item.message,
      item.hostname,
      item.actor,
      item.process,
      item.program_name,
      item.destination_domain,
      item.destination_ip,
      destinationLabel(item),
      item.kind
    ].filter(Boolean).join(" ").toLowerCase().includes(needle));
  }, [items, query]);

  const selected = visibleItems.find((item) => item.id === selectedID) || null;
  const dialogRef = useDialogFocus<HTMLDivElement>(Boolean(selected), () => {
    setSelectedID("");
    setActionMessage("");
    setActionError("");
  });

  function activate(item: AlertStreamItem) {
    setActionMessage("");
    setActionError("");
    setSelectedID(item.id);
  }

  async function addProcessWhitelist(item: AlertStreamItem) {
    if (!item.process) return;
    setSubmitting(true);
    setActionError("");
    setActionMessage("");
    try {
      await api.createProcessWhitelistEntry({
        executable: item.process,
        label: item.program_name || "安全告警进程",
        reason: `从安全告警 ${item.id} 添加`
      });
      setActionMessage(`进程 ${item.process} 已加入进程白名单`);
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setActionError(reason instanceof Error ? reason.message : "加入进程白名单失败");
    } finally {
      setSubmitting(false);
    }
  }

  async function addDestinationWhitelist(item: AlertStreamItem, type: "ip" | "domain", value: string) {
    setSubmitting(true);
    setActionError("");
    setActionMessage("");
    try {
      await api.createWhitelistRule({
        type,
        value,
        reason: `从安全告警 ${item.id} 添加`
      });
      setActionMessage(`${type === "domain" ? "域名" : "IP"} ${value} 已加入外发目的白名单`);
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setActionError(reason instanceof Error ? reason.message : "加入外发目的白名单失败");
    } finally {
      setSubmitting(false);
    }
  }

  function rowKey(event: KeyboardEvent<HTMLDivElement>, item: AlertStreamItem) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      activate(item);
    }
  }

  return (
    <div className="operations-page alert-stream-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">{eyebrow}</p>
          <h1>{heading}</h1>
          <p className="page-subtitle">{subtitle}</p>
        </div>
        <div className="hero-actions">
          <button className="secondary-button" onClick={() => setPaused((value) => !value)} type="button">
            {paused ? "继续实时刷新" : "暂停刷新"}
          </button>
          <button aria-label="立即刷新告警流水" className="secondary-button" disabled={refreshing} onClick={() => void load(true)} type="button">
            <RefreshIcon className={refreshing ? "spin" : ""} />
            刷新
          </button>
        </div>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

      <section className="alert-stream-toolbar">
        <div className="alert-stream-live">
          <span className={`live-dot ${paused ? "live-dot--paused" : ""}`} />
          <strong>{paused ? "实时刷新已暂停" : "实时接收中"}</strong>
          <span>显示 {visibleItems.length} / 最新 {items.length} 条</span>
        </div>
        <label className="alert-stream-search">
          <span className="sr-only">筛选告警流水</span>
          <input
            aria-label="筛选告警流水"
            onChange={(event) => setQuery(event.target.value)}
            placeholder="筛选域名、账号、进程、服务器…"
            value={query}
          />
        </label>
        <span className="alert-stream-updated">更新于 {displayTime(updatedAt)}</span>
      </section>

      <section className="alert-stream-window" aria-label="最新200条安全告警">
        <div className="alert-stream-head" role="row">
          <span>时间</span><span>级别</span><span>类型</span><span>服务器</span>
          <span>账号 / 程序</span><span>目标域名 / 地址</span><span>摘要</span>
        </div>
        {loading && items.length === 0 ? (
          <div className="alert-stream-empty">正在读取安全事件流…</div>
        ) : visibleItems.length === 0 ? (
          <div className="alert-stream-empty">{emptyText}</div>
        ) : (
          <div className="alert-stream-body">
            {visibleItems.map((item) => {
              const selectedRow = selectedID === item.id;
              return (
                <div
                  aria-expanded={selectedRow}
                  className={`alert-stream-row ${selectedRow ? "alert-stream-row--selected" : ""}`}
                  key={item.id}
                  onClick={() => activate(item)}
                  onKeyDown={(event) => rowKey(event, item)}
                  role="button"
                  tabIndex={0}
                >
                  <time dateTime={item.collected_at}>{displayTime(item.collected_at)}</time>
                  <span><b className={`stream-severity stream-severity--${item.severity}`}>{severityLabel(item.severity)}</b></span>
                  <span>{categoryLabel(item.category)}</span>
                  <span title={item.hostname}>{item.hostname || "—"}</span>
                  <span title={item.process || item.program_name}>
                    {item.actor || "—"}
                    <small>{item.program_name || item.process || "—"}</small>
                  </span>
                  <span title={destinationLabel(item)}>
                    {destinationLabel(item)}
                    <small>{evidenceNature(item)}</small>
                  </span>
                  <span title={item.message}>{item.message}</span>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {selected ? (
        <div
          className="modal-backdrop alert-modal-backdrop"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              setSelectedID("");
              setActionMessage("");
              setActionError("");
            }
          }}
        >
          <div
            aria-label="告警详细信息"
            aria-modal="true"
            className="modal-card alert-detail-modal"
            ref={dialogRef}
            role="dialog"
            tabIndex={-1}
          >
            <div className="alert-detail-heading">
              <div className="alert-detail-title">
                <ShieldIcon />
                <div>
                  <span>{categoryLabel(selected.category)} · {severityLabel(selected.severity)}</span>
                  <h2>{selected.title}</h2>
                  <p>{selected.message}</p>
                </div>
              </div>
              <button
                aria-label="关闭告警详情"
                className="modal-close"
                onClick={() => {
                  setSelectedID("");
                  setActionMessage("");
                  setActionError("");
                }}
                type="button"
              >
                <CloseIcon />
              </button>
            </div>

            <dl className="alert-detail-facts">
              <div><dt>采集时间</dt><dd>{displayTime(selected.collected_at)}</dd></div>
              <div><dt>服务器</dt><dd>{selected.hostname}</dd></div>
              <div><dt>账号</dt><dd>{selected.actor || "—"}</dd></div>
              <div><dt>进程</dt><dd>{selected.process || selected.program_name || "—"}</dd></div>
              <div><dt>目标</dt><dd>{destinationLabel(selected)}</dd></div>
              <div>
                <dt>判定性质</dt>
                <dd>
                  {selected.evidence?.gateway_action
                    ? `Agent 连接观测；网关按源 IP、时间和域名关联结果为${selected.evidence.gateway_action === "allowed" ? "放行" : "拒绝"}`
                    : selected.evidence?.decision_basis === "observed_only"
                      ? "连接观测，不是放行结果"
                      : "已确认安全事件"}
                </dd>
              </div>
              {remoteReturnMode ? (
                <>
                  <div>
                    <dt>回传文件</dt>
                    <dd>{returnFileNames(selected.evidence).join("、") || "未采集到"}</dd>
                  </div>
                  <div>
                    <dt>文件大小</dt>
                    <dd>{returnFileSizes(selected.evidence).join("、") || "未采集到"}</dd>
                  </div>
                  <div>
                    <dt>本次回传流量</dt>
                    <dd>{formatTransferBytes(selected.evidence?.bytes_out_delta || selected.evidence?.bytes_out_total)}</dd>
                  </div>
                  {transferArguments(selected.evidence).length > 0 ? (
                    <div>
                      <dt>传输命令</dt>
                      <dd><code>{displayTransferCommand(transferArguments(selected.evidence))}</code></dd>
                    </div>
                  ) : null}
                </>
              ) : null}
            </dl>

            {remoteReturnMode ? (
              <section className="alert-whitelist-actions" aria-label="回传告警说明">
                <h3>回传告警说明</h3>
                <p>该告警由 SSH、SFTP 或 RDP 的协议证据确认，记录真实文件回传。进程、域名或 IP 白名单不会抑制这类告警。</p>
              </section>
            ) : (
            <section className="alert-whitelist-actions" aria-label="快速加入白名单">
              <h3>快速加入白名单</h3>
              <p>直接把本次告警中确认安全的程序或目的地加入对应白名单，添加原因会自动关联告警 ID。</p>
              <div>
                {selected.process ? (
                  <span className="alert-whitelist-element">
                    <code>{selected.process}</code>
                    <button
                      className="secondary-button"
                      disabled={submitting}
                      onClick={() => void addProcessWhitelist(selected)}
                      type="button"
                    >
                      进程加入白名单
                    </button>
                  </span>
                ) : null}
                {selected.destination_domain ? (
                  <span className="alert-whitelist-element">
                    <code>{selected.destination_domain}</code>
                    <button
                      className="secondary-button"
                      disabled={submitting}
                      onClick={() => void addDestinationWhitelist(selected, "domain", String(selected.destination_domain))}
                      type="button"
                    >
                      域名加入白名单
                    </button>
                  </span>
                ) : null}
                {selected.destination_ip && selected.evidence?.proxy_transport !== true ? (
                  <span className="alert-whitelist-element">
                    <code>{selected.destination_ip}</code>
                    <button
                      className="secondary-button"
                      disabled={submitting}
                      onClick={() => void addDestinationWhitelist(selected, "ip", String(selected.destination_ip))}
                      type="button"
                    >
                      IP 加入白名单
                    </button>
                  </span>
                ) : null}
                {selected.destination_ip && selected.evidence?.proxy_transport === true ? (
                  <small>
                    代理地址 {selected.destination_ip} 已由内部网段规则覆盖；应添加真实目标域名，而不是重复添加代理 IP。
                  </small>
                ) : null}
              </div>
              {actionMessage ? <div className="alert-whitelist-success" role="status">{actionMessage}</div> : null}
              {actionError ? <div className="banner banner--error" role="alert">{actionError}</div> : null}
            </section>
            )}

            <h3>脱敏证据</h3>
            <pre className="alert-detail-evidence">{JSON.stringify(sanitizeEvidence(selected.evidence), null, 2)}</pre>
          </div>
        </div>
      ) : null}
    </div>
  );
}
