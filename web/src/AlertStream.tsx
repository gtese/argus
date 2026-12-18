import { KeyboardEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import { RefreshIcon, ShieldIcon } from "./icons";
import { sanitizeEvidence } from "./Evidence";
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

export function AlertStreamPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [items, setItems] = useState<AlertStreamItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selectedID, setSelectedID] = useState("");
  const [updatedAt, setUpdatedAt] = useState("");

  const load = useCallback(async (background = false) => {
    if (background) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const payload = await api.alertStream(200);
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
  }, [onSignedOut]);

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

  function activate(item: AlertStreamItem) {
    setSelectedID((current) => current === item.id ? "" : item.id);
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
          <p className="eyebrow eyebrow--dark">LIVE SECURITY EVENT STREAM</p>
          <h1>安全告警流水</h1>
          <p className="page-subtitle">
            最新 200 条原始安全告警，按采集时间滚动刷新，不做会话聚合。这里的“观测”表示网络连接证据，不代表防火墙或代理已经放行。
          </p>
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

      <section className="alert-stream-window" aria-label="最新200条安全告警流水">
        <div className="alert-stream-head" role="row">
          <span>时间</span><span>级别</span><span>类型</span><span>服务器</span>
          <span>账号 / 程序</span><span>目标域名 / 地址</span><span>摘要</span>
        </div>
        {loading && items.length === 0 ? (
          <div className="alert-stream-empty">正在读取安全事件流…</div>
        ) : visibleItems.length === 0 ? (
          <div className="alert-stream-empty">当前没有匹配的安全告警记录。</div>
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
        <section className="alert-stream-detail" aria-label="当前告警详细证据">
          <div>
            <ShieldIcon />
            <div>
              <span>{categoryLabel(selected.category)} · {severityLabel(selected.severity)}</span>
              <h2>{selected.title}</h2>
              <p>{selected.message}</p>
            </div>
          </div>
          <dl>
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
          </dl>
          <pre>{JSON.stringify(sanitizeEvidence(selected.evidence), null, 2)}</pre>
        </section>
      ) : null}
    </div>
  );
}
