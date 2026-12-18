import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api } from "./api";
import { sanitizeEvidence } from "./Evidence";
import { BellIcon, CloseIcon, RefreshIcon, ShieldIcon } from "./icons";
import type {
  AlertCategory,
  AlertFacets,
  AlertListResponse,
  AlertRecord,
  AlertSeverity,
  AlertStatus,
  Device,
  DestinationRule,
  DestinationRuleType
} from "./types";

export { AlertsPage } from "./AlertCenter";

function arrayFrom<T>(
  payload: T[] | { rules?: T[]; alerts?: T[]; items?: T[] } | null | undefined,
  key: "rules" | "alerts"
): T[] {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return [];
  const record = payload as { rules?: T[]; alerts?: T[]; items?: T[] };
  return Array.isArray(record[key]) ? record[key] : Array.isArray(record.items) ? record.items : [];
}

function handleAuthError(reason: unknown, onSignedOut: () => void): boolean {
  if (reason instanceof ApiError && reason.status === 401) {
    onSignedOut();
    return true;
  }
  return false;
}

function errorMessage(reason: unknown, fallback: string) {
  return reason instanceof Error ? reason.message : fallback;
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

const ruleTypeLabels: Record<DestinationRuleType, string> = {
  ip: "IP 地址",
  cidr: "IP/CIDR 网段",
  domain: "域名"
};

export function WhitelistPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [rules, setRules] = useState<DestinationRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [type, setType] = useState<DestinationRuleType>("domain");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setRules(arrayFrom(await api.whitelist(), "rules"));
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "无法加载外发目的白名单"));
      }
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  async function addRule(event: FormEvent) {
    event.preventDefault();
    const cleanValue = value.trim();
    const cleanReason = reason.trim();
    if (!cleanValue || !cleanReason) {
      setError("请填写规则值和变更原因。");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await api.createWhitelistRule({
        type,
        value: cleanValue,
        reason: cleanReason
      });
      setValue("");
      setReason("");
      await load();
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "新增白名单规则失败"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function deleteRule(rule: DestinationRule) {
    if (!window.confirm(`确认删除内部规则“${rule.value}”？该变更会写入审计日志。`)) {
      return;
    }
    const deleteReason = window.prompt("请输入删除原因（必填，将写入审计日志）：")?.trim();
    if (!deleteReason) {
      setError("删除规则必须填写变更原因。");
      return;
    }
    setError("");
    try {
      await api.deleteWhitelistRule(rule.id, deleteReason);
      setRules((current) => current.filter((entry) => entry.id !== rule.id));
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "删除白名单规则失败"));
      }
    }
  }

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">EGRESS DESTINATIONS</p>
          <h1>外发目的白名单</h1>
          <p className="page-subtitle">
            手工维护允许的 IP/CIDR 与域名。域名为 googleapis.com 时同时匹配该域名和所有子域名；未命中的外联进入审计和告警。
          </p>
        </div>
        <button
          aria-label="刷新白名单"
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

      <section className="panel operations-form-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">NEW INTERNAL RULE</span>
            <h2>新增白名单目的地</h2>
          </div>
        </div>
        <form className="operations-form" onSubmit={(event) => void addRule(event)}>
          <label className="field">
            <span>规则类型</span>
            <select
              aria-label="规则类型"
              onChange={(event) => setType(event.target.value as DestinationRuleType)}
              value={type}
            >
              <option value="domain">域名</option>
              <option value="cidr">IP/CIDR 网段</option>
              <option value="ip">IP 地址</option>
            </select>
          </label>
          <label className="field">
            <span>规则值</span>
            <input
              aria-label="规则值"
              onChange={(event) => setValue(event.target.value)}
              placeholder={type === "domain" ? "例如 googleapis.com" : type === "cidr" ? "例如 172.16.0.0/16" : "例如 172.16.50.110"}
              required
              value={value}
            />
          </label>
          <label className="field operations-reason">
            <span>变更原因</span>
            <input
              aria-label="变更原因"
              onChange={(event) => setReason(event.target.value)}
              placeholder="说明业务用途或变更单号"
              required
              value={reason}
            />
          </label>
          <button className="primary-button primary-button--compact" disabled={submitting} type="submit">
            {submitting ? "正在保存..." : "添加白名单"}
          </button>
        </form>
      </section>

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">DESTINATION ALLOWLIST</span>
            <h2>当前有效规则</h2>
          </div>
          <span className="count-badge">{rules.length} 条</span>
        </div>
        {loading ? (
          <div className="operations-loading">正在加载白名单...</div>
        ) : rules.length === 0 ? (
          <div className="table-empty">尚未配置白名单目的地。所有外联都会按外部行为记录。</div>
        ) : (
          <div className="operations-table-wrap">
            <table className="event-table operations-table">
              <thead>
                <tr>
                  <th>类型</th>
                  <th>规则值</th>
                  <th>原因</th>
                  <th>创建人</th>
                  <th>创建时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.id}>
                    <td><span className="policy-type">{ruleTypeLabels[rule.type] || rule.type}</span></td>
                    <td><code className="policy-value">{rule.value}</code></td>
                    <td>{rule.reason || "—"}</td>
                    <td>{rule.created_by || "admin"}</td>
                    <td><time dateTime={rule.created_at}>{displayTime(rule.created_at)}</time></td>
                    <td>
                      <button
                        aria-label={`删除 ${rule.value}`}
                        className="danger-button"
                        onClick={() => void deleteRule(rule)}
                        type="button"
                      >
                        删除
                      </button>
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

const statusLabels: Record<AlertStatus, string> = {
  open: "未处理",
  acknowledged: "已确认",
  closed: "已关闭"
};

function normalizeAlertStatus(value: unknown): AlertStatus {
  const status = String(value || "open").toLowerCase();
  if (status === "ack" || status === "acknowledged") return "acknowledged";
  if (status === "closed" || status === "resolved") return "closed";
  return "open";
}

function normalizeAlert(raw: AlertRecord): AlertRecord {
  const evidence = raw.evidence || {};
  const destinationPort = raw.destination_port ?? Number(evidence.destination_port || 0);
  const destinationDomain = raw.destination_domain || String(evidence.destination_domain || "");
  const destinationIP = raw.destination_ip || String(evidence.destination_ip || "");
  const destinationBase =
    raw.destination ||
    (destinationDomain && destinationIP && destinationDomain !== destinationIP
      ? `${destinationDomain} (${destinationIP})`
      : destinationDomain || destinationIP);
  const destination = destinationBase && destinationPort
    ? `${destinationBase}:${destinationPort}`
    : destinationBase;
  const programName =
    raw.program_name ||
    String(evidence.program_name || raw.process?.split("/").filter(Boolean).pop() || "");
  const url = raw.url || String(evidence.url || "");
  const contentAlert = /content/i.test(String(raw.kind || ""));
  const safeEvidence = sanitizeEvidence(
    raw.evidence || {
      event_id: raw.last_event_id,
      kind: raw.kind,
      severity: raw.severity,
      destination_ip: destinationIP,
      destination_domain: destinationDomain,
      destination_port: destinationPort || undefined,
      program_name: programName,
      url: url || undefined,
      url_source: raw.url_source || String(evidence.url_source || ""),
      url_visibility: raw.url_visibility || String(evidence.url_visibility || ""),
      browser: raw.browser || String(evidence.browser || ""),
      actor: raw.actor,
      process: raw.process
    }
  );
  return {
    ...raw,
    id: raw.id,
    status: normalizeAlertStatus(raw.status),
    title: contentAlert ? "敏感内容外发" : raw.title || "外部目的地访问",
    summary: contentAlert
      ? `内容规则命中 ${raw.count ?? raw.occurrence_count ?? 1} 次，正文和秘密片段未保存。`
      : raw.summary || raw.message || destination || "检测到白名单之外的外联行为",
    account: raw.account || raw.actor,
    destination,
    destination_port: destinationPort || undefined,
    program_name: programName,
    url: url || undefined,
    count: raw.count ?? raw.occurrence_count ?? 1,
    created_at: raw.created_at || raw.first_seen_at,
    evidence: safeEvidence
  };
}

function LegacyAlertsPage({
  onSignedOut,
  devices = []
}: {
  onSignedOut: () => void;
  devices?: Device[];
}) {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [statusFilter, setStatusFilter] = useState<"all" | AlertStatus>("all");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<AlertRecord | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const payload = await api.alerts(statusFilter, 200);
      setAlerts(
        arrayFrom(payload, "alerts").map((raw) => {
          const alert = normalizeAlert(raw);
          const device = devices.find(
            (entry) => (entry.device_id || entry.id) === alert.device_id
          );
          return { ...alert, hostname: alert.hostname || device?.hostname };
        })
      );
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "无法加载告警中心"));
      }
    } finally {
      setLoading(false);
    }
  }, [devices, onSignedOut, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!selected) return;
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [selected]);

  const visibleAlerts = useMemo(
    () => alerts.filter((alert) => statusFilter === "all" || alert.status === statusFilter),
    [alerts, statusFilter]
  );

  async function transition(alert: AlertRecord, next: "acknowledged" | "closed") {
    setBusyId(alert.id);
    setError("");
    try {
      const response = next === "acknowledged"
        ? await api.acknowledgeAlert(alert.id)
        : await api.closeAlert(alert.id);
      const updated = response && typeof response === "object" && "id" in response
        ? normalizeAlert({ ...alert, ...(response as AlertRecord), status: next })
        : { ...alert, status: next };
      setAlerts((current) => current.map((entry) => entry.id === alert.id ? updated : entry));
      setSelected((current) => current?.id === alert.id ? updated : current);
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "更新告警状态失败"));
      }
    } finally {
      setBusyId("");
    }
  }

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">ALERT CENTER</p>
          <h1>告警中心</h1>
          <p className="page-subtitle">
            查看白名单外联及账号、防火墙和客户端变化。一期只审计和记录人工处理结果。
          </p>
        </div>
        <button
          aria-label="刷新告警"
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
            <span className="panel-kicker">ALERT QUEUE</span>
            <h2>安全告警</h2>
          </div>
          <div className="filter-tabs" aria-label="告警状态筛选">
            {(["all", "open", "acknowledged", "closed"] as const).map((value) => (
              <button
                className={`filter-tab ${statusFilter === value ? "active" : ""}`}
                key={value}
                onClick={() => setStatusFilter(value)}
                type="button"
              >
                {value === "all" ? "全部" : statusLabels[value]}
              </button>
            ))}
          </div>
        </div>

        {loading ? (
          <div className="operations-loading">正在加载告警...</div>
        ) : visibleAlerts.length === 0 ? (
          <div className="table-empty">当前筛选条件下没有告警。</div>
        ) : (
          <div className="alert-list">
            {visibleAlerts.map((alert) => (
              <article className="alert-card" key={alert.id}>
                <div className={`alert-icon alert-icon--${alert.status}`}><BellIcon /></div>
                <div className="alert-main">
                  <div className="alert-heading">
                    <div>
                      <span className={`alert-status alert-status--${alert.status}`}>
                        {statusLabels[alert.status]}
                      </span>
                      <h3>{alert.title}</h3>
                    </div>
                    <time dateTime={alert.last_seen_at || alert.created_at}>
                      {displayTime(alert.last_seen_at || alert.created_at)}
                    </time>
                  </div>
                  <p>{alert.summary}</p>
                  <div className="alert-meta">
                    <span>服务器：{alert.hostname || alert.device_id?.slice(0, 8) || "未知"}</span>
                    <span>账号：{alert.account || "—"}</span>
                    <span>进程：{alert.process || "—"}</span>
                    <span>程序：{alert.program_name || "—"}</span>
                    <span>端口：{alert.destination_port || "—"}</span>
                    {alert.browser ? <span>浏览器：{alert.browser}</span> : null}
                    <span>次数：{alert.count || 1}</span>
                  </div>
                  {alert.url ? (
                    <p className="alert-url">
                      URL：<span>{alert.url}</span>
                      {alert.url_source ? <small>来源：{alert.url_source}</small> : null}
                    </p>
                  ) : null}
                </div>
                <div className="alert-actions">
                  <button className="secondary-button compact" onClick={() => setSelected(alert)} type="button">
                    查看证据
                  </button>
                  {alert.status === "open" ? (
                    <button
                      className="secondary-button compact"
                      disabled={busyId === alert.id}
                      onClick={() => void transition(alert, "acknowledged")}
                      type="button"
                    >
                      确认告警
                    </button>
                  ) : null}
                  {alert.status !== "closed" ? (
                    <button
                      className="danger-outline-button compact"
                      disabled={busyId === alert.id}
                      onClick={() => void transition(alert, "closed")}
                      type="button"
                    >
                      关闭告警
                    </button>
                  ) : null}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      {selected ? (
        <div className="evidence-backdrop" role="presentation" onMouseDown={(event) => {
          if (event.target === event.currentTarget) setSelected(null);
        }}>
          <aside aria-label="告警证据" className="evidence-drawer" role="dialog">
            <div className="evidence-heading">
              <div>
                <span className="panel-kicker">ALERT EVIDENCE</span>
                <h2>{selected.title}</h2>
              </div>
              <button aria-label="关闭证据" className="modal-close" onClick={() => setSelected(null)} type="button">
                <CloseIcon />
              </button>
            </div>
            <div className="evidence-summary">
              <ShieldIcon />
              <div>
                <span>当前状态</span>
                <strong>{statusLabels[selected.status]}</strong>
              </div>
            </div>
            <dl className="evidence-facts">
              <div><dt>告警 ID</dt><dd>{selected.id}</dd></div>
              <div><dt>首次发现</dt><dd>{displayTime(selected.created_at)}</dd></div>
              <div><dt>最近发生</dt><dd>{displayTime(selected.last_seen_at)}</dd></div>
              <div><dt>发生时次数</dt><dd>{selected.count || 1}</dd></div>
            </dl>
            <h3>脱敏证据</h3>
            <pre>{JSON.stringify(sanitizeEvidence(selected.evidence), null, 2)}</pre>
          </aside>
        </div>
      ) : null}
    </div>
  );
}
