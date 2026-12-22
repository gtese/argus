import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api } from "./api";
import { sanitizeEvidence } from "./Evidence";
import { useDialogFocus } from "./useDialogFocus";
import { BellIcon, CloseIcon, RefreshIcon, ShieldIcon } from "./icons";
import type {
  AlertCategory,
  AlertFacets,
  AlertListResponse,
  AlertQuery,
  AlertRecord,
  AlertSeverity,
  AlertStatus,
  Device
} from "./types";

const categoryOrder: AlertCategory[] = [
  "egress",
  "remote_session",
  "content",
  "account",
  "host_config",
  "client",
  "operations",
  "other"
];

const categoryLabels: Record<AlertCategory, string> = {
  egress: "数据外发",
  remote_session: "远程会话回传",
  content: "内容命中",
  account: "账号权限",
  host_config: "主机配置",
  client: "客户端状态",
  operations: "平台操作",
  other: "其他"
};

const categoryDescriptions: Record<AlertCategory, string> = {
  egress: "命令、工具、浏览器和网盘访问白名单外目标",
  remote_session: "SSH、SFTP、FTP、RDP、VNC 会话向远端回传的数据",
  content: "外发路径中的秘密、代码及受控数据特征命中",
  account: "sudo、特权账号及账号状态",
  host_config: "防火墙、监听端口和主机配置",
  client: "离线、证书、队列与客户端健康",
  operations: "凭据、扫描、部署、归档和发布任务",
  other: "尚未归类的告警"
};

const severityOrder: AlertSeverity[] = ["critical", "high", "medium", "low", "info"];
const severityLabels: Record<AlertSeverity, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示"
};

const statusLabels: Record<AlertStatus, string> = {
  open: "未处理",
  acknowledged: "已确认",
  closed: "已关闭"
};

function displayAccount(alert: AlertRecord) {
  if (!alert.account) return "—";
  const sourceLabels: Record<string, string> = {
    local: "本地",
    ad: "AD",
    nss: "NSS"
  };
  const source = sourceLabels[alert.actor_account_source || ""];
  return source ? `${alert.account}（${source}）` : alert.account;
}

function displayIPInfo(alert: AlertRecord) {
  const info = alert.destination_ip_info;
  if (!info) return "";
  if (info.status === "failed") return "IP 情报：查询暂不可用（已缓存）";
  if (info.status === "not_found") return "IP 情报：数据库未收录（已缓存）";
  const location = [info.country, info.region, info.city].filter(
    (part, index, parts) => part && parts.indexOf(part) === index
  ).join(" · ");
  const network = [info.asn ? `AS${info.asn}` : "", info.as_org || info.isp || ""]
    .filter(Boolean)
    .join(" ");
  return ["位置：" + (location || "未知"), network].filter(Boolean).join(" · ");
}

type TimeRange = "all" | "24h" | "7d" | "30d";

function displayTime(value?: string) {
  if (!value) return "未知时间";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).format(date);
}

function errorMessage(reason: unknown, fallback: string) {
  return reason instanceof Error ? reason.message : fallback;
}

function handleAuthError(reason: unknown, onSignedOut: () => void): boolean {
  if (reason instanceof ApiError && reason.status === 401) {
    onSignedOut();
    return true;
  }
  return false;
}

function normalizeStatus(value: unknown): AlertStatus {
  const status = String(value || "open").toLowerCase();
  if (status === "ack" || status === "acknowledged") return "acknowledged";
  if (status === "closed" || status === "resolved") return "closed";
  return "open";
}

function normalizeSeverity(value: unknown, category: AlertCategory): AlertSeverity {
  const severity = String(value || "").toLowerCase();
  if (severityOrder.includes(severity as AlertSeverity)) return severity as AlertSeverity;
  if (category === "egress" || category === "remote_session" || category === "content") return "high";
  return "medium";
}

function classifyAlert(kind: string, explicit?: unknown): AlertCategory {
  if (categoryOrder.includes(explicit as AlertCategory)) return explicit as AlertCategory;
  const value = kind.toLowerCase().replaceAll("_", ".");
  if (/remote|session\.egress/.test(value)) return "remote_session";
  if (/content/.test(value)) return "content";
  if (/browser|external|network|destination/.test(value)) return "egress";
  if (/sudo|root|account|privilege|group/.test(value)) return "account";
  if (/firewall|listen|host|config/.test(value)) return "host_config";
  if (/offline|certificate|queue|spool|ip.*mismatch|client|degrad/.test(value)) return "client";
  if (/credential|scan|deploy|archive|backup|release|job|task/.test(value)) return "operations";
  return "other";
}

function normalizeAlert(raw: AlertRecord): AlertRecord {
  const evidence = raw.evidence || {};
  const category = classifyAlert(String(raw.kind || ""), raw.category);
  const severity = normalizeSeverity(raw.severity, category);
  const destinationPort = raw.destination_port ?? Number(evidence.destination_port || 0);
  const destinationDomain = raw.destination_domain || String(evidence.destination_domain || "");
  const destinationIP = raw.destination_ip || String(evidence.destination_ip || "");
  const destinationBase =
    raw.destination ||
    (destinationDomain && destinationIP && destinationDomain !== destinationIP
      ? `${destinationDomain} (${destinationIP})`
      : destinationDomain || destinationIP);
  const destination =
    destinationBase && destinationPort ? `${destinationBase}:${destinationPort}` : destinationBase;
  const programName =
    raw.program_name ||
    String(evidence.program_name || raw.process?.split("/").filter(Boolean).pop() || "");
  const url = raw.url || String(evidence.url || "");
  const contentAlert = category === "content";
  const safeEvidence = sanitizeEvidence(
    raw.evidence || {
      event_id: raw.last_event_id,
      kind: raw.kind,
      severity,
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
    status: normalizeStatus(raw.status),
    category,
    severity,
    title: contentAlert ? raw.title || "敏感内容外发" : raw.title || "安全告警",
    summary: contentAlert
      ? raw.summary ||
        `内容规则命中 ${raw.count ?? raw.occurrence_count ?? 1} 次，正文和秘密片段未保存。`
      : raw.summary || raw.message || destination || "检测到需要安全人员关注的告警行为",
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

function normalizeCountMap(value: unknown): Record<string, number> {
  if (!value || typeof value !== "object") return {};
  if (Array.isArray(value)) {
    const result: Record<string, number> = {};
    for (const entry of value) {
      if (!entry || typeof entry !== "object") continue;
      const item = entry as Record<string, unknown>;
      const key = String(item.value ?? item.key ?? item.name ?? item.id ?? item.device_id ?? "");
      const count = Number(item.count ?? item.total ?? 0);
      if (key && Number.isFinite(count)) result[key.toLowerCase()] = count;
    }
    return result;
  }
  const result: Record<string, number> = {};
  for (const [key, count] of Object.entries(value as Record<string, unknown>)) {
    if (typeof count === "number" && Number.isFinite(count)) {
      result[key.toLowerCase()] = count;
    } else if (count && typeof count === "object") {
      const nested = count as Record<string, unknown>;
      const numeric = Number(nested.count ?? nested.total ?? 0);
      if (Number.isFinite(numeric)) result[key.toLowerCase()] = numeric;
    }
  }
  return result;
}

function deriveFacets(alerts: AlertRecord[]): AlertFacets {
  const categories: Record<string, number> = {};
  const severities: Record<string, number> = {};
  const statuses: Record<string, number> = {};
  const devices: Record<string, number> = {};
  for (const alert of alerts) {
    const category = alert.category || "other";
    const severity = alert.severity || "medium";
    categories[category] = (categories[category] || 0) + 1;
    severities[severity] = (severities[severity] || 0) + 1;
    statuses[alert.status] = (statuses[alert.status] || 0) + 1;
    if (alert.device_id) devices[alert.device_id] = (devices[alert.device_id] || 0) + 1;
  }
  return { categories, severities, statuses, devices };
}

function formatBytes(value: unknown) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) return "";
  if (numeric >= 1024 * 1024 * 1024) return `${(numeric / 1024 / 1024 / 1024).toFixed(1)} GiB`;
  if (numeric >= 1024 * 1024) return `${(numeric / 1024 / 1024).toFixed(1)} MiB`;
  if (numeric >= 1024) return `${(numeric / 1024).toFixed(1)} KiB`;
  return `${numeric} B`;
}

function alertMatches(
  alert: AlertRecord,
  filters: {
    status: "all" | AlertStatus;
    category: "all" | AlertCategory;
    severity: "all" | AlertSeverity;
    deviceId: string;
    search: string;
    from?: string;
  }
) {
  if (filters.status !== "all" && alert.status !== filters.status) return false;
  if (filters.category !== "all" && alert.category !== filters.category) return false;
  if (filters.severity !== "all" && alert.severity !== filters.severity) return false;
  if (filters.deviceId && alert.device_id !== filters.deviceId) return false;
  if (filters.from) {
    const timestamp = Date.parse(alert.last_seen_at || alert.last_event_id || alert.created_at || "");
    if (Number.isFinite(timestamp) && timestamp < Date.parse(filters.from)) return false;
  }
  if (filters.search) {
    const needle = filters.search.toLowerCase();
    const haystack = [
      alert.title,
      alert.summary,
      alert.account,
      alert.program_name,
      alert.process,
      alert.destination_ip,
      alert.destination_domain,
      alert.destination,
      alert.url,
      alert.browser,
      alert.protocol,
      String(alert.evidence?.protocol || ""),
      String(alert.evidence?.session_id || ""),
      String(alert.evidence?.file_name || ""),
      String(alert.evidence?.source_path || ""),
      String(alert.evidence?.remote_computer || ""),
      ...(Array.isArray(alert.evidence?.file_names) ? alert.evidence.file_names.map(String) : [])
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (!haystack.includes(needle)) return false;
  }
  return true;
}

export function AlertsPage({
  onSignedOut,
  devices = []
}: {
  onSignedOut: () => void;
  devices?: Device[];
}) {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [serverFacets, setServerFacets] = useState<AlertFacets>({});
  const [statusFilter, setStatusFilter] = useState<"all" | AlertStatus>("all");
  const [categoryFilter, setCategoryFilter] = useState<"all" | AlertCategory>("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | AlertSeverity>("all");
  const [deviceFilter, setDeviceFilter] = useState("");
  const [timeRange, setTimeRange] = useState<TimeRange>("all");
  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState("");
  const [busyId, setBusyId] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<AlertRecord | null>(null);
  const requestSequence = useRef(0);
  const evidenceRef = useDialogFocus<HTMLElement>(Boolean(selected), () => setSelected(null));

  const fromForRange = useCallback((range: TimeRange) => {
    if (range === "all") return undefined;
    const hours = range === "24h" ? 24 : range === "7d" ? 24 * 7 : 24 * 30;
    return new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();
  }, []);

  const load = useCallback(
    async (append = false, cursor = "") => {
      const sequence = ++requestSequence.current;
      if (append) setLoadingMore(true);
      else setLoading(true);
      setError("");
      try {
        const query: AlertQuery = {
          status: statusFilter,
          limit: 200
        };
        if (categoryFilter !== "all") query.category = categoryFilter;
        if (severityFilter !== "all") query.severity = severityFilter;
        if (deviceFilter) query.device_id = deviceFilter;
        const from = fromForRange(timeRange);
        if (from) query.from = from;
        if (appliedSearch) query.q = appliedSearch;
        if (cursor) query.cursor = cursor;
        const payload = await api.alerts(query, 200);
        if (sequence !== requestSequence.current) return;
        const response = Array.isArray(payload) ? undefined : (payload as AlertListResponse);
        const rawAlerts = Array.isArray(payload)
          ? payload
          : Array.isArray(response?.alerts)
            ? response.alerts
            : Array.isArray(response?.items)
              ? response.items
              : [];
        const normalized = rawAlerts.map(normalizeAlert).map((alert) => {
          const device = devices.find((entry) => (entry.device_id || entry.id) === alert.device_id);
          return { ...alert, hostname: alert.hostname || device?.hostname };
        });
        setAlerts((current) => (append ? [...current, ...normalized] : normalized));
        setServerFacets(
          response?.facets && !append
            ? {
                categories: normalizeCountMap(response.facets.categories),
                severities: normalizeCountMap(response.facets.severities),
                statuses: normalizeCountMap(response.facets.statuses),
                devices: normalizeCountMap(response.facets.devices)
              }
            : {}
        );
        setHasMore(Boolean(response?.has_more));
        setNextCursor(response?.next_cursor || "");
      } catch (cause) {
        if (!handleAuthError(cause, onSignedOut)) {
          setError(errorMessage(cause, "无法加载告警中心"));
        }
      } finally {
        if (sequence === requestSequence.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [
      appliedSearch,
      categoryFilter,
      deviceFilter,
      devices,
      fromForRange,
      onSignedOut,
      severityFilter,
      statusFilter,
      timeRange
    ]
  );

  useEffect(() => {
    void load(false);
  }, [load]);

  const activeFrom = fromForRange(timeRange);
  const visibleAlerts = useMemo(
    () =>
      alerts.filter((alert) =>
        alertMatches(alert, {
          status: statusFilter,
          category: categoryFilter,
          severity: severityFilter,
          deviceId: deviceFilter,
          search: appliedSearch,
          from: activeFrom
        })
      ),
    [activeFrom, alerts, appliedSearch, categoryFilter, deviceFilter, severityFilter, statusFilter]
  );
  const effectiveFacets = useMemo(() => {
    const derived = deriveFacets(visibleAlerts);
    return {
      categories: Object.keys(serverFacets.categories || {}).length
        ? serverFacets.categories
        : derived.categories,
      severities: Object.keys(serverFacets.severities || {}).length
        ? serverFacets.severities
        : derived.severities,
      statuses: Object.keys(serverFacets.statuses || {}).length
        ? serverFacets.statuses
        : derived.statuses,
      devices: Object.keys(serverFacets.devices || {}).length
        ? serverFacets.devices
        : derived.devices
    };
  }, [serverFacets, visibleAlerts]);

  const groupedAlerts = useMemo(() => {
    const categories =
      categoryFilter === "all"
        ? categoryOrder
        : categoryOrder.filter((category) => category === categoryFilter);
    return categories
      .map((category) => ({
        category,
        alerts: visibleAlerts
          .filter((alert) => alert.category === category)
          .sort((left, right) => {
            const severityDelta =
              severityOrder.indexOf(left.severity || "medium") -
              severityOrder.indexOf(right.severity || "medium");
            if (severityDelta !== 0) return severityDelta;
            return Date.parse(right.last_seen_at || right.created_at || "") -
              Date.parse(left.last_seen_at || left.created_at || "");
          })
      }))
      .filter((group) => group.alerts.length > 0);
  }, [categoryFilter, visibleAlerts]);

  const openCount =
    effectiveFacets.statuses?.open ??
    visibleAlerts.filter((alert) => alert.status === "open").length;
  const urgentCount =
    (effectiveFacets.severities?.critical || 0) + (effectiveFacets.severities?.high || 0);
  const affectedDevices = Object.keys(effectiveFacets.devices || {}).length;
  const occurrenceTotal = visibleAlerts.reduce((sum, alert) => sum + (alert.count || 1), 0);

  function applySearch(event: FormEvent) {
    event.preventDefault();
    setAppliedSearch(searchInput.trim());
  }

  function resetFilters() {
    setStatusFilter("all");
    setCategoryFilter("all");
    setSeverityFilter("all");
    setDeviceFilter("");
    setTimeRange("all");
    setSearchInput("");
    setAppliedSearch("");
  }

  async function transition(alert: AlertRecord, next: "acknowledged" | "closed") {
    setBusyId(alert.id);
    setError("");
    try {
      const response =
        next === "acknowledged"
          ? await api.acknowledgeAlert(alert.id)
          : await api.closeAlert(alert.id);
      const updated =
        response && typeof response === "object" && "id" in response
          ? normalizeAlert({ ...alert, ...(response as AlertRecord), status: next })
          : { ...alert, status: next };
      setAlerts((current) => {
        if (statusFilter !== "all" && updated.status !== statusFilter) {
          return current.filter((entry) => entry.id !== alert.id);
        }
        return current.map((entry) => (entry.id === alert.id ? updated : entry));
      });
      setSelected((current) => (current?.id === alert.id ? updated : current));
    } catch (cause) {
      if (!handleAuthError(cause, onSignedOut)) {
        setError(errorMessage(cause, "更新告警状态失败"));
      }
    } finally {
      setBusyId("");
    }
  }

  return (
    <div className="operations-page security-alert-center">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">SECURITY OPERATIONS CENTER</p>
          <h1>安全告警中心</h1>
          <p className="page-subtitle">
            按风险类别、严重级别、资产和时间集中研判用户数据传输与远程会话回传行为。
          </p>
        </div>
        <button
          aria-label="刷新告警"
          className="secondary-button"
          disabled={loading}
          onClick={() => void load(false)}
          type="button"
        >
          <RefreshIcon />
          刷新
        </button>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

      <section className="security-kpi-grid" aria-label="告警态势摘要">
        <article className="security-kpi security-kpi--open">
          <span>未处理告警</span>
          <strong>{openCount}</strong>
          <small>当前筛选范围内待研判</small>
        </article>
        <article className="security-kpi security-kpi--urgent">
          <span>严重 / 高危</span>
          <strong>{urgentCount}</strong>
          <small>需要优先人工处置</small>
        </article>
        <article className="security-kpi security-kpi--assets">
          <span>涉及资产</span>
          <strong>{affectedDevices}</strong>
          <small>当前结果关联的服务器</small>
        </article>
        <article className="security-kpi security-kpi--events">
          <span>当前结果</span>
          <strong>{visibleAlerts.length}</strong>
          <small>累计发生 {occurrenceTotal} 次</small>
        </article>
      </section>

      <section className="panel security-filter-panel">
        <div className="security-category-tabs" aria-label="告警类别" role="tablist">
          <button
            aria-selected={categoryFilter === "all"}
            className={`security-category-tab ${categoryFilter === "all" ? "active" : ""}`}
            onClick={() => setCategoryFilter("all")}
            role="tab"
            type="button"
          >
            <span>全部告警</span>
            <strong>{visibleAlerts.length}</strong>
          </button>
          {categoryOrder.map((category) => (
            <button
              aria-selected={categoryFilter === category}
              className={`security-category-tab ${categoryFilter === category ? "active" : ""}`}
              key={category}
              onClick={() => setCategoryFilter(category)}
              role="tab"
              title={categoryDescriptions[category]}
              type="button"
            >
              <span>{categoryLabels[category]}</span>
              <strong>{effectiveFacets.categories?.[category] || 0}</strong>
            </button>
          ))}
        </div>

        <div className="security-filter-row">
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
          <div className="security-select-group">
            <label className="security-filter-field">
              <span>严重级别</span>
              <select
                aria-label="严重级别"
                onChange={(event) => setSeverityFilter(event.target.value as "all" | AlertSeverity)}
                value={severityFilter}
              >
                <option value="all">全部级别</option>
                {severityOrder.map((severity) => (
                  <option key={severity} value={severity}>{severityLabels[severity]}</option>
                ))}
              </select>
            </label>
            <label className="security-filter-field">
              <span>服务器</span>
              <select
                aria-label="服务器"
                onChange={(event) => setDeviceFilter(event.target.value)}
                value={deviceFilter}
              >
                <option value="">全部服务器</option>
                {devices.map((device) => {
                  const id = device.device_id || device.id || "";
                  return id ? <option key={id} value={id}>{device.hostname || id}</option> : null;
                })}
              </select>
            </label>
            <label className="security-filter-field">
              <span>时间范围</span>
              <select
                aria-label="时间范围"
                onChange={(event) => setTimeRange(event.target.value as TimeRange)}
                value={timeRange}
              >
                <option value="all">全部时间</option>
                <option value="24h">最近 24 小时</option>
                <option value="7d">最近 7 天</option>
                <option value="30d">最近 30 天</option>
              </select>
            </label>
          </div>
          <form className="security-search" onSubmit={applySearch}>
            <label>
              <span className="sr-only">搜索告警</span>
              <input
                aria-label="搜索告警"
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="搜索域名、IP、账号、程序、URL 或会话"
                type="search"
                value={searchInput}
              />
            </label>
            <button className="secondary-button compact" type="submit">搜索</button>
            <button className="filter-tab" onClick={resetFilters} type="button">重置</button>
          </form>
        </div>
      </section>

      <section className="security-results-panel">
        <div className="security-results-heading">
          <div>
            <span className="panel-kicker">TRIAGED FINDINGS</span>
            <h2>
              {categoryFilter === "all" ? "分类告警" : categoryLabels[categoryFilter]}
            </h2>
            <p>
              {categoryFilter === "all"
                ? "按安全风险分类查看，高危优先排序。"
                : categoryDescriptions[categoryFilter]}
            </p>
          </div>
          <span className="security-result-count">{visibleAlerts.length} 条结果</span>
        </div>

        {loading ? (
          <div className="operations-loading">正在聚合安全告警...</div>
        ) : groupedAlerts.length === 0 ? (
          <div className="table-empty">当前筛选条件下没有告警。</div>
        ) : (
          groupedAlerts.map((group) => (
            <section className="security-alert-group" key={group.category}>
              <div className="security-group-heading">
                <div>
                  <span className={`alert-category-mark alert-category-mark--${group.category}`} />
                  <h3>{categoryLabels[group.category]}</h3>
                </div>
                <span>{group.alerts.length} 条</span>
              </div>
              <div className="alert-list">
                {group.alerts.map((alert) => (
                  <article className="alert-card security-alert-card" key={alert.id}>
                    <div className={`alert-icon alert-icon--${alert.status}`}><BellIcon /></div>
                    <div className="alert-main">
                      <div className="alert-heading">
                        <div>
                          <div className="security-alert-tags">
                            <span className={`severity-badge severity-badge--${alert.severity || "medium"}`}>
                              {severityLabels[alert.severity || "medium"]}
                            </span>
                            <span className={`alert-status alert-status--${alert.status}`}>
                              {statusLabels[alert.status]}
                            </span>
                          </div>
                          <h3>{alert.title}</h3>
                        </div>
                        <time dateTime={alert.last_seen_at || alert.created_at}>
                          {displayTime(alert.last_seen_at || alert.created_at)}
                        </time>
                      </div>
                      <p>{alert.summary}</p>
                      <div className="alert-meta">
                        <span>服务器：{alert.hostname || alert.device_id?.slice(0, 8) || "未知"}</span>
                        <span>账号：{displayAccount(alert)}</span>
                        <span>进程：{alert.process || "—"}</span>
                        <span>程序：{alert.program_name || "—"}</span>
                        <span>端口：{alert.destination_port || "—"}</span>
                        {displayIPInfo(alert) ? <span>{displayIPInfo(alert)}</span> : null}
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
            </section>
          ))
        )}
        {hasMore ? (
          <div className="security-load-more">
            <button
              className="secondary-button"
              disabled={loadingMore}
              onClick={() => void load(true, nextCursor)}
              type="button"
            >
              {loadingMore ? "正在加载..." : "加载更多告警"}
            </button>
          </div>
        ) : null}
      </section>

      {selected ? (
        <div
          className="evidence-backdrop"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setSelected(null);
          }}
          role="presentation"
        >
          <aside
            aria-label="告警证据"
            aria-modal="true"
            className="evidence-drawer"
            ref={evidenceRef}
            role="dialog"
            tabIndex={-1}
          >
            <div className="evidence-heading">
              <div>
                <span className="panel-kicker">ALERT EVIDENCE</span>
                <h2>{selected.title}</h2>
                <div className="security-alert-tags">
                  <span className={`severity-badge severity-badge--${selected.severity || "medium"}`}>
                    {severityLabels[selected.severity || "medium"]}
                  </span>
                  <span>{categoryLabels[selected.category || "other"]}</span>
                </div>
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
              <div><dt>目标</dt><dd>{selected.destination || selected.destination_domain || selected.destination_ip || "—"}</dd></div>
              {displayIPInfo(selected) ? <div><dt>IP 归属</dt><dd>{displayIPInfo(selected)}</dd></div> : null}
              <div><dt>程序 / 进程</dt><dd>{selected.program_name || "—"} · {selected.process || "—"}</dd></div>
              <div><dt>账号</dt><dd>{displayAccount(selected)}</dd></div>
              <div><dt>协议 / 端口</dt><dd>{String(selected.evidence?.protocol || selected.kind || "—")} / {selected.destination_port || "—"}</dd></div>
              <div><dt>浏览器</dt><dd>{selected.browser || "—"}</dd></div>
              {selected.evidence?.file_transfer_confirmed ? (
                <div>
                  <dt>文件传输证据</dt>
                  <dd>已确认 · {String(selected.evidence.transfer_process || "文件传输进程")}</dd>
                </div>
              ) : null}
              {Array.isArray(selected.evidence?.file_names) && selected.evidence.file_names.length > 0 ? (
                <div>
                  <dt>回传文件</dt>
                  <dd>{selected.evidence.file_names.map(String).join("、")}</dd>
                </div>
              ) : null}
              {typeof selected.evidence?.file_name === "string" && selected.evidence.file_name && !Array.isArray(selected.evidence?.file_names) ? (
                <div>
                  <dt>回传文件</dt>
                  <dd>{selected.evidence.file_name}</dd>
                </div>
              ) : null}
              {selected.evidence?.file_size_bytes ? (
                <div><dt>文件大小</dt><dd>{formatBytes(selected.evidence.file_size_bytes)}</dd></div>
              ) : null}
              {selected.evidence?.source_path ? (
                <div><dt>最近来源路径</dt><dd>{String(selected.evidence.source_path)}</dd></div>
              ) : null}
              <div><dt>回传流量</dt><dd>{formatBytes(selected.evidence?.bytes_out_delta || selected.evidence?.bytes_out_total) || "—"}</dd></div>
              <div><dt>审计级别</dt><dd>{String(selected.evidence?.audit_level || "事件级")}</dd></div>
              <div><dt>内容可见性</dt><dd>{String(selected.evidence?.content_visibility || selected.url_visibility || "未知")}</dd></div>
            </dl>
            {selected.url ? (
              <div className="evidence-url">
                <span>安全 URL</span>
                <code>{selected.url}</code>
              </div>
            ) : null}
            <h3>脱敏证据</h3>
            <pre>{JSON.stringify(sanitizeEvidence(selected.evidence), null, 2)}</pre>
          </aside>
        </div>
      ) : null}
    </div>
  );
}
