import { lazy, Suspense, KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, api } from "./api";
import { sanitizeEvidence } from "./Evidence";
import {
  ActivityIcon,
  BellIcon,
  CloseIcon,
  CopyIcon,
  KeyIcon,
  RefreshIcon,
  ServerIcon,
  ShieldIcon
} from "./icons";
import {
  deviceId,
  eventActorLabel,
  eventAttributes,
  eventKindLabel,
  eventSummary,
  inventoryFor,
  isOnline,
  relativeTime,
  lastSeen
} from "./normalize";
import { useDialogFocus } from "./useDialogFocus";
import type { AlertStreamItem, Device, EventRecord, InventoryView, RemoteTransferSummary } from "./types";

import { ArrowUpRight } from "lucide-react";
import { formatTimestamp, formatBytes } from "./postureFormat";
import type { DrillMode, DrillScope } from "./RemoteDrill";

const RemoteDrill = lazy(() => import("./RemoteDrill"));

type DashboardID = "global" | "egress" | "remote" | "content" | "fleet";
type FeedMode = "events" | "alerts" | "logs";
type TimeRange = "1h" | "24h" | "7d" | "all";
type RiskLevel = "critical" | "high" | "medium" | "low" | "info";

type DashboardDefinition = {
  id: DashboardID;
  label: string;
  caption: string;
  kicker: string;
  preferredFeed: FeedMode;
};

type DetailSelection =
  | { type: "event" | "log"; record: EventRecord }
  | { type: "alert"; item: AlertStreamItem };

type Kpi = {
  drill?: DrillMode;
  label: string;
  value: string;
  detail: string;
  tone: "ink" | "red" | "green" | "amber" | "blue";
  icon: ReactNode;
};

const DASHBOARDS: DashboardDefinition[] = [
  {
    id: "global",
    label: "全局安全",
    caption: "资产、告警与事件总览",
    kicker: "GLOBAL SECURITY POSTURE",
    preferredFeed: "events"
  },
  {
    id: "egress",
    label: "外发与代理",
    caption: "外部目的地与代理关联",
    kicker: "EGRESS & PROXY",
    preferredFeed: "alerts"
  },
  {
    id: "remote",
    label: "回传审计",
    caption: "SSH / SFTP / RDP 文件回传",
    kicker: "REMOTE RETURN AUDIT",
    preferredFeed: "alerts"
  },
  {
    id: "content",
    label: "内容风险",
    caption: "敏感内容与芯片研发特征",
    kicker: "CONTENT RISK",
    preferredFeed: "alerts"
  },
  {
    id: "fleet",
    label: "终端与采集",
    caption: "资产健康与覆盖情况",
    kicker: "FLEET HEALTH",
    preferredFeed: "logs"
  }
];

const TIME_RANGES: Array<{ value: TimeRange; label: string; duration?: number }> = [
  { value: "1h", label: "最近 1 小时", duration: 60 * 60 * 1000 },
  { value: "24h", label: "最近 24 小时", duration: 24 * 60 * 60 * 1000 },
  { value: "7d", label: "最近 7 天", duration: 7 * 24 * 60 * 60 * 1000 },
  { value: "all", label: "全部时间" }
];

const SEVERITY_LABELS: Record<RiskLevel, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示"
};

const RISK_CATEGORIES: Array<{
  id: string;
  label: string;
  dashboard: DashboardID;
  color: string;
}> = [
  { id: "egress", label: "外发与代理", dashboard: "egress", color: "#b34a42" },
  { id: "remote_session", label: "远程回传", dashboard: "remote", color: "#9a6a1d" },
  { id: "content", label: "内容命中", dashboard: "content", color: "#815a73" },
  { id: "client", label: "客户端健康", dashboard: "fleet", color: "#3f6d5b" }
];

function dashboardIcon(id: DashboardID): ReactNode {
  switch (id) {
    case "egress": return <ActivityIcon />;
    case "remote": return <CopyIcon />;
    case "content": return <BellIcon />;
    case "fleet": return <ServerIcon />;
    default: return <ShieldIcon />;
  }
}

function parseTimestamp(value?: string): number {
  if (!value) return Number.NaN;
  return Date.parse(value);
}

function inTimeRange(value: string | undefined, range: TimeRange): boolean {
  if (range === "all") return true;
  const timestamp = parseTimestamp(value);
  if (!Number.isFinite(timestamp)) return false;
  const config = TIME_RANGES.find((entry) => entry.value === range);
  return timestamp >= Date.now() - (config?.duration || 0);
}

function normalizedRisk(value?: string): RiskLevel {
  return ["critical", "high", "medium", "low", "info"].includes(String(value))
    ? value as RiskLevel
    : "medium";
}

function eventRisk(event: EventRecord): RiskLevel {
  switch (event.kind) {
    case "content.match":
      return ["credential", "credentials", "password", "api_key", "token", "private_key"].includes(
        String(event.content?.content_type || event.content_evidence?.content_type || "")
      ) ? "critical" : "high";
    case "remote.session.egress":
    case "auth.failure":
    case "sudo.exec":
      return "high";
    case "network.connect":
    case "browser.navigation":
    case "client.degraded":
      return "medium";
    case "inventory.sudo":
    case "inventory.firewall":
    case "inventory.patch":
    case "client.heartbeat":
      return "low";
    default:
      return "info";
  }
}

function eventMatchesDashboard(event: EventRecord, dashboard: DashboardID): boolean {
  const kind = event.kind || "";
  switch (dashboard) {
    case "egress":
      return ["network.connect", "browser.navigation"].includes(kind);
    case "remote":
      return ["remote.session.egress", "session.start", "session.end"].includes(kind);
    case "content":
      return kind === "content.match";
    case "fleet":
      return !["network.connect", "browser.navigation", "remote.session.egress", "content.match"].includes(kind);
    default:
      return true;
  }
}

function alertMatchesDashboard(alert: AlertStreamItem, dashboard: DashboardID): boolean {
  if (dashboard === "global") return true;
  if (dashboard === "egress") return alert.category === "egress";
  if (dashboard === "remote") return alert.category === "remote_session";
  if (dashboard === "content") return alert.category === "content";
  return !["egress", "remote_session", "content"].includes(alert.category);
}

function eventSearchText(event: EventRecord): string {
  const attributes = eventAttributes(event);
  return [
    eventKindLabel(event.kind),
    event.hostname,
    event.device_id,
    event.actor?.username,
    event.process?.executable,
    event.flow?.domain,
    event.flow?.destination_ip,
    event.flow?.destination_port,
    event.content?.content_type,
    event.content?.content_class,
    event.content?.rule_ids?.join(" "),
    attributes.file_name,
    attributes.file_names,
    attributes.protocol,
    attributes.transfer_process,
    eventSummary(event)
  ].filter(Boolean).join(" ").toLowerCase();
}

function alertSearchText(alert: AlertStreamItem): string {
  const evidence = alert.evidence || {};
  return [
    alert.title,
    alert.message,
    alert.hostname,
    alert.actor,
    alert.process,
    alert.program_name,
    alert.destination_domain,
    alert.destination_ip,
    alert.destination_port,
    alert.kind,
    alert.category,
    evidence.file_name,
    evidence.file_names,
    evidence.protocol,
    evidence.transfer_process
  ].filter(Boolean).join(" ").toLowerCase();
}

function situationEventSummary(event: EventRecord): string {
  const attributes = eventAttributes(event);
  if (event.kind === "network.connect") {
    const destination = event.flow?.domain || event.flow?.destination_ip || "未知目标";
    const port = event.flow?.destination_port ? `:${event.flow.destination_port}` : "";
    return `${destination}${port}${event.flow?.via_proxy ? " · 经代理" : ""}`;
  }
  if (event.kind === "remote.session.egress") {
    const fileName = attributes.file_name || attributes.file_names || "未取得文件名";
    const protocol = attributes.protocol || "remote";
    const bytes = formatBytes(attributes.bytes_out_delta || attributes.bytes_out_total);
    return `${protocol.toUpperCase()} · ${fileName} · ${bytes}`;
  }
  if (event.kind === "content.match") {
    return eventSummary(event);
  }
  return eventSummary(event);
}

function alertTarget(alert: AlertStreamItem): string {
  const evidence = alert.evidence || {};
  if (evidence.remote_computer) return String(evidence.remote_computer);
  if (alert.destination_domain) return alert.destination_domain;
  if (alert.destination_ip) {
    return `${alert.destination_ip}${alert.destination_port ? `:${alert.destination_port}` : ""}`;
  }
  if (evidence.remote_ip) {
    return `${String(evidence.remote_ip)}${evidence.remote_port ? `:${String(evidence.remote_port)}` : ""}`;
  }
  return "—";
}

function alertCategoryLabel(category: string): string {
  const labels: Record<string, string> = {
    egress: "数据外发",
    remote_session: "远程回传",
    content: "内容命中",
    client: "客户端",
    account: "账号权限",
    host_config: "主机配置",
    operations: "平台操作"
  };
  return labels[category] || category || "其他";
}

function countDistinct(values: Array<string | undefined>): number {
  return new Set(values.filter((value): value is string => Boolean(value))).size;
}

function buildActivityBuckets(events: EventRecord[], alerts: AlertStreamItem[]) {
  const currentHour = Math.floor(Date.now() / 3_600_000) * 3_600_000;
  const buckets = Array.from({ length: 24 }, (_, index) => ({
    at: currentHour - (23 - index) * 3_600_000,
    count: 0
  }));
  const add = (timestamp?: string) => {
    const value = parseTimestamp(timestamp);
    if (!Number.isFinite(value)) return;
    const hour = Math.floor(value / 3_600_000) * 3_600_000;
    const index = 23 - Math.round((currentHour - hour) / 3_600_000);
    if (index >= 0 && index < buckets.length) buckets[index].count += 1;
  };
  events.forEach((event) => add(event.collected_at || event.received_at));
  alerts.forEach((alert) => add(alert.collected_at));
  return buckets;
}

export function SituationDashboard({
  devices,
  events,
  logs,
  loading,
  refreshing,
  error,
  onRefresh,
  onEnroll,
  onSignedOut
}: {
  devices: Device[];
  events: EventRecord[];
  logs: EventRecord[];
  loading: boolean;
  refreshing: boolean;
  error: string;
  onRefresh: () => void;
  onEnroll: () => void;
  onSignedOut: () => void;
}) {
  const [activeDashboard, setActiveDashboard] = useState<DashboardID>("global");
  const [feedMode, setFeedMode] = useState<FeedMode>("events");
  const [timeRange, setTimeRange] = useState<TimeRange>("24h");
  const [serverFilter, setServerFilter] = useState("");
  const [riskFilter, setRiskFilter] = useState<"all" | RiskLevel>("all");
  const [query, setQuery] = useState("");
  const [focusDeviceId, setFocusDeviceId] = useState("");
  const [alerts, setAlerts] = useState<AlertStreamItem[]>([]);
  const [remoteSummary, setRemoteSummary] = useState<(RemoteTransferSummary & { since?: string }) | null>(null);
  const [drill, setDrill] = useState<DrillScope | null>(null);
  const summaryRequest = useRef(0);
  const drillTrigger = useRef<HTMLButtonElement | null>(null);
  const [alertsUpdatedAt, setAlertsUpdatedAt] = useState("");
  const [streamPaused, setStreamPaused] = useState(false);
  const [streamWarning, setStreamWarning] = useState("");
  const [alertsRefreshing, setAlertsRefreshing] = useState(false);
  const [detail, setDetail] = useState<DetailSelection | null>(null);
  const dashboardRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const detailRef = useDialogFocus<HTMLElement>(Boolean(detail), () => setDetail(null));

  const loadAlertStream = useCallback(async (background = false) => {
    if (background) setAlertsRefreshing(true);
    try {
      const payload = await api.alertStream(200);
      setAlerts(Array.isArray(payload.items) ? payload.items.slice(0, 200) : []);
      setAlertsUpdatedAt(payload.generated_at || new Date().toISOString());
      setStreamWarning("");
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        onSignedOut();
        return;
      }
      setStreamWarning("告警流暂时不可用，仍可查看已采集事件与运行日志。");
    } finally {
      setAlertsRefreshing(false);
    }
  }, [onSignedOut]);

  const loadRemoteSummary = useCallback(async () => {
    const request = ++summaryRequest.current;
    const duration = TIME_RANGES.find((entry) => entry.value === timeRange)?.duration;
    const since = duration ? new Date(Date.now() - duration).toISOString() : undefined;
    try {
      const payload = await api.remoteTransferSummary({
        since,
        deviceId: serverFilter || undefined,
        risk: riskFilter,
        search: query
      });
      if (request !== summaryRequest.current) return;
      setRemoteSummary(
        payload && typeof payload.sessions === "number" && Array.isArray(payload.activity)
          ? { ...payload, since }
          : null
      );
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        onSignedOut();
        return;
      }
      if (request === summaryRequest.current) setRemoteSummary(null);
    }
  }, [onSignedOut, query, riskFilter, serverFilter, timeRange]);

  useEffect(() => {
    void loadAlertStream();
  }, [loadAlertStream]);

  useEffect(() => {
    if (streamPaused) return;
    const timer = window.setInterval(() => {
      void loadAlertStream(true);
      if (activeDashboard === "remote") void loadRemoteSummary();
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [activeDashboard, loadAlertStream, loadRemoteSummary, streamPaused]);

  useEffect(() => {
    if (activeDashboard !== "remote") return;
    setRemoteSummary(null);
    void loadRemoteSummary();
  }, [activeDashboard, loadRemoteSummary]);

  const allInventoryEvents = useMemo(() => [...events, ...logs], [events, logs]);
  const visibleDevices = useMemo(
    () => serverFilter
      ? devices.filter((device) => deviceId(device) === serverFilter)
      : devices,
    [devices, serverFilter]
  );
  const onlineDevices = visibleDevices.filter((device) => isOnline(device)).length;
  const latestVersion = visibleDevices.map((device) => device.agent_version).filter(Boolean)[0];
  const activeDefinition = DASHBOARDS.find((entry) => entry.id === activeDashboard) || DASHBOARDS[0];

  const deviceMatches = useCallback((id?: string) => {
    return !serverFilter || id === serverFilter;
  }, [serverFilter]);

  const scopedEvents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return events.filter((event) => {
      if (!eventMatchesDashboard(event, activeDashboard)) return false;
      if (!deviceMatches(event.device_id)) return false;
      if (!inTimeRange(event.collected_at || event.received_at, timeRange)) return false;
      if (riskFilter !== "all" && eventRisk(event) !== riskFilter) return false;
      if (needle && !eventSearchText(event).includes(needle)) return false;
      return true;
    }).sort((left, right) => {
      return parseTimestamp(right.collected_at || right.received_at) -
        parseTimestamp(left.collected_at || left.received_at);
    });
  }, [activeDashboard, deviceMatches, events, query, riskFilter, timeRange]);

  const scopedAlerts = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (!alertMatchesDashboard(alert, activeDashboard)) return false;
      if (!deviceMatches(alert.device_id)) return false;
      if (!inTimeRange(alert.collected_at, timeRange)) return false;
      if (riskFilter !== "all" && normalizedRisk(alert.severity) !== riskFilter) return false;
      if (needle && !alertSearchText(alert).includes(needle)) return false;
      return true;
    });
  }, [activeDashboard, alerts, deviceMatches, query, riskFilter, timeRange]);

  const scopedLogs = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return logs.filter((event) => {
      if (!deviceMatches(event.device_id)) return false;
      if (!inTimeRange(event.collected_at || event.received_at, timeRange)) return false;
      if (riskFilter !== "all" && eventRisk(event) !== riskFilter) return false;
      if (needle && !eventSearchText(event).includes(needle)) return false;
      return true;
    }).sort((left, right) => {
      return parseTimestamp(right.collected_at || right.received_at) -
        parseTimestamp(left.collected_at || left.received_at);
    });
  }, [deviceMatches, logs, query, riskFilter, timeRange]);

  const chartEvents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return events.filter((event) => {
      if (!eventMatchesDashboard(event, activeDashboard) || !deviceMatches(event.device_id)) return false;
      if (riskFilter !== "all" && eventRisk(event) !== riskFilter) return false;
      return !needle || eventSearchText(event).includes(needle);
    });
  }, [activeDashboard, deviceMatches, events, query, riskFilter]);

  const chartAlerts = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (!alertMatchesDashboard(alert, activeDashboard) || !deviceMatches(alert.device_id)) return false;
      if (riskFilter !== "all" && normalizedRisk(alert.severity) !== riskFilter) return false;
      return !needle || alertSearchText(alert).includes(needle);
    });
  }, [activeDashboard, alerts, deviceMatches, query, riskFilter]);

  const localActivityBuckets = useMemo(
    () => buildActivityBuckets(chartEvents, chartAlerts),
    [chartAlerts, chartEvents]
  );
  const activityBuckets = activeDashboard === "remote" && remoteSummary
    ? remoteSummary.activity
    : localActivityBuckets;
  const activityMax = Math.max(1, ...activityBuckets.map((bucket) => bucket.count));
  const activityTotal = activityBuckets.reduce((sum, bucket) => sum + bucket.count, 0);

  const distributionAlerts = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (!deviceMatches(alert.device_id) || !inTimeRange(alert.collected_at, timeRange)) return false;
      if (riskFilter !== "all" && normalizedRisk(alert.severity) !== riskFilter) return false;
      return !needle || alertSearchText(alert).includes(needle);
    });
  }, [alerts, deviceMatches, query, riskFilter, timeRange]);

  const riskCounts = RISK_CATEGORIES.map((category) => {
    let count = distributionAlerts.filter((alert) =>
      category.id === "egress"
        ? alert.category === "egress"
        : alert.category === category.id
    ).length;
    if (activeDashboard === "remote" && remoteSummary && category.id === "remote_session") {
      count = remoteSummary.sessions;
    }
    return { ...category, count };
  });
  const riskTotal = Math.max(1, riskCounts.reduce((sum, category) => sum + category.count, 0));

  const alertHighCount = alerts.filter((alert) =>
    ["critical", "high"].includes(normalizedRisk(alert.severity))
  ).length;
  const egressSignalCount = events.filter((event) =>
    ["network.connect", "browser.navigation"].includes(event.kind || "")
  ).length;
  const remoteSignalCount = events.filter((event) => event.kind === "remote.session.egress").length;
  const contentSignalCount = events.filter((event) => event.kind === "content.match").length;

  const dashboardBadge = (id: DashboardID): string => {
    if (id === "global") return alertHighCount ? String(alertHighCount) : "实时";
    if (id === "egress") return String(egressSignalCount);
    if (id === "remote") return String(remoteSummary?.raw_events ?? remoteSignalCount);
    if (id === "content") return String(contentSignalCount);
    return `${onlineDevices}/${visibleDevices.length}`;
  };

  const selectDashboard = (id: DashboardID) => {
    const definition = DASHBOARDS.find((entry) => entry.id === id);
    setActiveDashboard(id);
    setFeedMode(definition?.preferredFeed || "events");
  };

  function moveDashboard(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft" && event.key !== "Home" && event.key !== "End") {
      return;
    }
    event.preventDefault();
    let nextIndex = index;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % DASHBOARDS.length;
    if (event.key === "ArrowLeft") nextIndex = (index - 1 + DASHBOARDS.length) % DASHBOARDS.length;
    if (event.key === "Home") nextIndex = 0;
    if (event.key === "End") nextIndex = DASHBOARDS.length - 1;
    selectDashboard(DASHBOARDS[nextIndex].id);
    window.requestAnimationFrame(() => dashboardRefs.current[nextIndex]?.focus());
  }

  function resetFilters() {
    setTimeRange("24h");
    setServerFilter("");
    setRiskFilter("all");
    setQuery("");
  }

  const focusDevice = visibleDevices.find((device) => deviceId(device) === focusDeviceId)
    || visibleDevices[0]
    || null;
  const focusInventory = focusDevice ? inventoryFor(focusDevice, allInventoryEvents) : null;

  const kpis = buildKpis({
    dashboard: activeDashboard,
    devices: visibleDevices,
    online: onlineDevices,
    latestVersion,
    events: scopedEvents,
    alerts: scopedAlerts,
    allEvents: events,
    allLogs: logs,
    remoteSummary
  });

  const feedTabs: Array<{ id: FeedMode; label: string; count: number }> = [
    { id: "events", label: "事件", count: scopedEvents.length },
    { id: "alerts", label: "告警", count: scopedAlerts.length },
    { id: "logs", label: "日志", count: scopedLogs.length }
  ];

  const detailPayload = detail
    ? detail.type === "alert"
      ? {
          title: detail.item.title,
          message: detail.item.message,
          severity: detail.item.severity,
          category: detail.item.category,
          hostname: detail.item.hostname,
          actor: detail.item.actor,
          collected_at: detail.item.collected_at,
          evidence: sanitizeEvidence(detail.item.evidence)
        }
      : {
          event_id: detail.record.event_id || detail.record.id,
          kind: detail.record.kind,
          collected_at: detail.record.collected_at,
          hostname: detail.record.hostname,
          device_id: detail.record.device_id,
          actor: detail.record.actor,
          process: detail.record.process?.executable,
          flow: detail.record.flow,
          content: detail.record.content || detail.record.content_evidence,
          attributes: sanitizeEvidence(eventAttributes(detail.record))
        }
    : null;
  const detailMeta = detail
    ? detail.type === "alert"
      ? {
          collectedAt: detail.item.collected_at,
          receivedAt: detail.item.received_at,
          hostname: detail.item.hostname,
          actor: detail.item.actor || "—",
          kind: alertCategoryLabel(detail.item.category)
        }
      : {
          collectedAt: detail.record.collected_at,
          receivedAt: detail.record.received_at,
          hostname: detail.record.hostname || detail.record.device_id || "—",
          actor: detail.record.actor?.username || "—",
          kind: eventKindLabel(detail.record.kind)
        }
    : null;

  return (
    <div className="situation-dashboard">
      <section className="situation-hero">
        <div>
          <p className="eyebrow eyebrow--dark">SECURITY POSTURE COMMAND</p>
          <h1>运行态势总览</h1>
          <p className="page-subtitle">
            汇聚资产、外发、回传、内容与采集覆盖；切换视图查看当前最需要关注的信号，下方统一检索事件、告警和日志。
          </p>
        </div>
        <div className="situation-hero-actions">
          <span className={`situation-live ${streamPaused ? "is-paused" : ""}`}>
            <i className="status-dot" />
            {streamPaused ? "告警流已暂停" : "告警流实时刷新"}
          </span>
          <button
            aria-label={streamPaused ? "继续刷新告警流" : "暂停刷新告警流"}
            className="secondary-button situation-compact-button"
            onClick={() => setStreamPaused((current) => !current)}
            type="button"
          >
            {streamPaused ? "继续" : "暂停"}
          </button>
          <button
            aria-label="刷新态势数据"
            className="secondary-button situation-compact-button"
            disabled={refreshing || alertsRefreshing}
            onClick={() => {
              onRefresh();
              void loadAlertStream(true);
              if (activeDashboard === "remote") void loadRemoteSummary();
            }}
            type="button"
          >
            <RefreshIcon className={refreshing || alertsRefreshing ? "spin" : ""} />
            刷新
          </button>
          <button className="primary-button primary-button--compact" onClick={onEnroll} type="button">
            <KeyIcon />
            接入新服务器
          </button>
        </div>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {streamWarning ? <div className="situation-stream-warning">{streamWarning}</div> : null}

      <section className="situation-dashboard-switch" aria-label="态势大屏快速切换">
        <div className="situation-switch-heading">
          <div>
            <span className="panel-kicker">POSTURE VIEWS</span>
            <strong>态势视图</strong>
          </div>
          <small>使用左右方向键快速切换</small>
        </div>
        <div className="situation-switch-grid" role="tablist" aria-label="态势大屏">
          {DASHBOARDS.map((definition, index) => {
            const selected = activeDashboard === definition.id;
            return (
              <button
                aria-controls="situation-feed-panel"
                aria-selected={selected}
                className={`situation-switch-card ${selected ? "active" : ""}`}
                key={definition.id}
                onClick={() => selectDashboard(definition.id)}
                onKeyDown={(event) => moveDashboard(event, index)}
                ref={(element) => { dashboardRefs.current[index] = element; }}
                role="tab"
                tabIndex={selected ? 0 : -1}
                type="button"
              >
                <span className="situation-switch-icon">{dashboardIcon(definition.id)}</span>
                <span className="situation-switch-copy">
                  <strong>{definition.label}</strong>
                  <small>{definition.caption}</small>
                </span>
                <span className="situation-switch-count">{dashboardBadge(definition.id)}</span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="situation-filter-bar" aria-label="态势汇总筛选">
        <div className="situation-filter-title">
          <span className="panel-kicker">SUMMARY FILTERS</span>
          <strong>汇总筛选</strong>
        </div>
        <label className="situation-filter-field">
          <span>时间范围</span>
          <select
            aria-label="态势时间范围"
            onChange={(event) => setTimeRange(event.target.value as TimeRange)}
            value={timeRange}
          >
            {TIME_RANGES.map((entry) => (
              <option key={entry.value} value={entry.value}>{entry.label}</option>
            ))}
          </select>
        </label>
        <label className="situation-filter-field">
          <span>服务器</span>
          <select
            aria-label="态势服务器筛选"
            onChange={(event) => {
              setServerFilter(event.target.value);
              setFocusDeviceId(event.target.value);
            }}
            value={serverFilter}
          >
            <option value="">全部服务器</option>
            {devices.map((device) => {
              const id = deviceId(device);
              return <option key={id} value={id}>{device.hostname || id}</option>;
            })}
          </select>
        </label>
        <label className="situation-filter-field">
          <span>风险等级</span>
          <select
            aria-label="态势风险等级"
            onChange={(event) => setRiskFilter(event.target.value as "all" | RiskLevel)}
            value={riskFilter}
          >
            <option value="all">全部等级</option>
            <option value="critical">严重</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
            <option value="info">提示</option>
          </select>
        </label>
        <label className="situation-filter-search">
          <span>搜索</span>
          <input
            aria-label="筛选态势事件"
            onChange={(event) => setQuery(event.target.value)}
            placeholder="服务器、账号、进程、域名、文件名或规则…"
            value={query}
          />
        </label>
        <button className="secondary-button situation-reset-button" onClick={resetFilters} type="button">
          重置筛选
        </button>
      </section>

      <section className="situation-kpi-grid" aria-label={`${activeDefinition.label}关键指标`}>
        {kpis.map(({ drill: mode, ...kpi }) => {
          const content = (
            <>
              {mode && <ArrowUpRight className="remote-kpi-arrow" aria-hidden="true" size={18} />}
              <div className="situation-kpi-icon">{kpi.icon}</div>
              <div>
                <span>{kpi.label}</span>
                <strong>{loading ? "—" : kpi.value}</strong>
                <small>{kpi.detail}</small>
              </div>
            </>
          );
          const style = `situation-kpi situation-kpi--${kpi.tone}`;
          return mode ? (
            <button key={kpi.label} className={style} type="button" aria-haspopup="dialog"
              aria-label={`查看${kpi.label}明细 ${kpi.value}`}
              onClick={(event) => {
                drillTrigger.current = event.currentTarget;
                const range = TIME_RANGES.find((entry) => entry.value === timeRange)!;
                const until = remoteSummary?.generated_at || new Date().toISOString();
                setDrill({
                  mode, until, range: range.label,
                  since: remoteSummary?.since ?? (range.duration ? new Date(Date.parse(until) - range.duration).toISOString() : ""),
                  risk: riskFilter, riskLabel: riskFilter === "all" ? "全部等级" : SEVERITY_LABELS[riskFilter],
                  server: serverFilter, search: query.trim()
                });
              }}>{content}</button>
          ) : <article className={style} key={kpi.label}>{content}</article>;
        })}
        {drill && <Suspense fallback={<span role="status">正在打开回传明细…</span>}>
          <RemoteDrill scope={drill} devices={devices} onSignedOut={onSignedOut}
            onClose={() => { setDrill(null); drillTrigger.current?.focus(); }} />
        </Suspense>}
      </section>

      <section className="situation-insights">
        <article className="situation-panel situation-timeline-panel">
          <div className="situation-panel-head">
            <div>
              <span className="panel-kicker">SIGNAL ACTIVITY</span>
              <h2>近 24 小时信号活跃度</h2>
            </div>
            <span className="situation-panel-meta">{activeDefinition.kicker} · {activityTotal} 个信号</span>
          </div>
          <div className="situation-timeline-chart">
            <svg
              aria-label={`近24小时共${activityTotal}个信号，单小时最高${activityMax}个`}
              className="situation-bars"
              role="img"
              viewBox="0 0 240 68"
            >
              {activityBuckets.map((bucket, index) => {
                const height = bucket.count === 0 ? 2 : Math.max(5, Math.round((bucket.count / activityMax) * 52));
                return (
                  <rect
                    className={index === activityBuckets.length - 1 ? "situation-bar situation-bar--latest" : "situation-bar"}
                    height={height}
                    key={bucket.at}
                    rx="2.5"
                    width="6.8"
                    x={3 + index * 9.85}
                    y={62 - height}
                  >
                    <title>{`${new Date(bucket.at).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })} · ${bucket.count} 个信号`}</title>
                  </rect>
                );
              })}
            </svg>
            <div className="situation-bars-axis" aria-hidden="true">
              <span>-24h</span><span>-18h</span><span>-12h</span><span>-6h</span><span>现在</span>
            </div>
          </div>
          <div className="situation-timeline-foot">
            <span>统计口径：当前视图内安全事件与告警</span>
            <strong>峰值 {activityMax}/小时</strong>
          </div>
        </article>

        <article className="situation-panel situation-risk-panel">
          <div className="situation-panel-head">
            <div>
              <span className="panel-kicker">RISK DISTRIBUTION</span>
              <h2>风险构成与快速切换</h2>
            </div>
          </div>
          <div className="situation-risk-list">
            {riskCounts.map((category) => {
              const percentage = category.count === 0 ? 0 : Math.round((category.count / riskTotal) * 100);
              return (
                <button
                  aria-pressed={activeDashboard === category.dashboard}
                  className={`situation-risk-row ${activeDashboard === category.dashboard ? "active" : ""}`}
                  key={category.id}
                  onClick={() => selectDashboard(category.dashboard)}
                  type="button"
                >
                  <span className="situation-risk-label">
                    <i style={{ background: category.color }} />
                    {category.label}
                  </span>
                  <span className="situation-risk-track">
                    <span style={{ background: category.color, width: `${percentage}%` }} />
                  </span>
                  <strong>{category.count}</strong>
                </button>
              );
            })}
          </div>
          <p className="situation-panel-note">
            点击任一分组直接切换态势大屏；远程回传按会话去重，其余数值来自当前告警流和筛选条件。
          </p>
        </article>

        <article className="situation-panel situation-asset-panel">
          <div className="situation-panel-head">
            <div>
              <span className="panel-kicker">ASSET FOCUS</span>
              <h2>焦点资产</h2>
            </div>
            <span className="situation-panel-meta">{visibleDevices.length} 台</span>
          </div>
          {focusDevice && focusInventory ? (
            <AssetFocus
              devices={visibleDevices}
              focusDevice={focusDevice}
              inventory={focusInventory}
              onFocus={setFocusDeviceId}
            />
          ) : (
            <div className="situation-empty-assets">
              <ServerIcon />
              <strong>还没有受管服务器</strong>
              <span>点击“接入新服务器”创建一次性令牌并部署客户端。</span>
            </div>
          )}
        </article>
      </section>

      <section className="situation-panel situation-feed-panel" id="situation-feed-panel">
        <div className="situation-feed-head">
          <div>
            <span className="panel-kicker">UNIFIED INVESTIGATION FEED</span>
            <h2>事件、告警与日志</h2>
            <p>{activeDefinition.label} · {activeDefinition.caption}</p>
          </div>
          <div className="situation-feed-controls">
            <div className="situation-feed-tabs" aria-label="明细类型" role="tablist">
              {feedTabs.map((tab) => (
                <button
                  aria-selected={feedMode === tab.id}
                  className={feedMode === tab.id ? "active" : ""}
                  key={tab.id}
                  onClick={() => setFeedMode(tab.id)}
                  role="tab"
                  type="button"
                >
                  {tab.label}
                  <strong>{tab.count}</strong>
                </button>
              ))}
            </div>
            <span className="situation-updated">
              告警更新于 {alertsUpdatedAt ? formatTimestamp(alertsUpdatedAt) : "等待数据"}
            </span>
          </div>
        </div>

        {loading ? (
          <div className="situation-feed-empty">正在加载态势数据…</div>
        ) : feedMode === "alerts" ? (
          <AlertFeed items={scopedAlerts.slice(0, 80)} onSelect={(item) => setDetail({ type: "alert", item })} />
        ) : feedMode === "logs" ? (
          <EventFeed
            items={scopedLogs.slice(0, 80)}
            kind="log"
            onSelect={(record) => setDetail({ type: "log", record })}
            total={scopedLogs.length}
          />
        ) : (
          <EventFeed
            items={scopedEvents.slice(0, 80)}
            kind="event"
            onSelect={(record) => setDetail({ type: "event", record })}
            total={scopedEvents.length}
          />
        )}
      </section>

      {detail && detailPayload && detailMeta ? (
        <div
          className="evidence-backdrop"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setDetail(null);
          }}
          role="presentation"
        >
          <aside
            aria-label="态势详情"
            aria-modal="true"
            className="evidence-drawer situation-detail-drawer"
            ref={detailRef}
            role="dialog"
            tabIndex={-1}
          >
            <div className="evidence-heading">
              <div>
                <span className="panel-kicker">POSTURE EVIDENCE</span>
                <h2>{detail.type === "alert" ? detail.item.title : eventKindLabel(detail.record.kind)}</h2>
                <p>{detail.type === "alert" ? detail.item.message : situationEventSummary(detail.record)}</p>
              </div>
              <button aria-label="关闭态势详情" className="modal-close" onClick={() => setDetail(null)} type="button">
                <CloseIcon />
              </button>
            </div>
            <dl className="evidence-facts">
              <div><dt>时间</dt><dd>{formatTimestamp(detailMeta.collectedAt || detailMeta.receivedAt)}</dd></div>
              <div><dt>服务器</dt><dd>{detailMeta.hostname}</dd></div>
              <div><dt>账号</dt><dd>{detailMeta.actor}</dd></div>
              <div><dt>类型</dt><dd>{detailMeta.kind}</dd></div>
            </dl>
            <h3>脱敏详情</h3>
            <pre>{JSON.stringify(detailPayload, null, 2)}</pre>
          </aside>
        </div>
      ) : null}
    </div>
  );
}

function buildKpis({
  dashboard,
  devices,
  online,
  latestVersion,
  events,
  alerts,
  allEvents,
  allLogs,
  remoteSummary
}: {
  dashboard: DashboardID;
  devices: Device[];
  online: number;
  latestVersion?: string;
  events: EventRecord[];
  alerts: AlertStreamItem[];
  allEvents: EventRecord[];
  allLogs: EventRecord[];
  remoteSummary?: RemoteTransferSummary | null;
}): Kpi[] {
  const pendingInventory = devices.filter((device) => {
    const inventory = inventoryFor(device, [...allEvents, ...allLogs]);
    return inventory.sudoAccounts.length === 0;
  }).length;
  const networkEvents = events.filter((event) => event.kind === "network.connect");
  const uniqueDestinations = countDistinct(networkEvents.map((event) =>
    event.flow?.domain || event.flow?.destination_ip
  ));
  const remoteEvents = events.filter((event) => event.kind === "remote.session.egress");
  const contentEvents = events.filter((event) => event.kind === "content.match");
  const returnBytes = remoteEvents.reduce((sum, event) => {
    return sum + Number(eventAttributes(event).bytes_out_delta || 0);
  }, 0);
  const contentRules = contentEvents.flatMap((event) =>
    event.content?.rule_ids || event.content_evidence?.rule_ids || []
  );
  const contentActors = contentEvents.map((event) => event.actor?.username);
  const egressActors = networkEvents.map((event) => event.actor?.username);
  const proxyCount = networkEvents.filter((event) => event.flow?.via_proxy).length;
  const versions = [...new Set(devices.map((device) => device.agent_version).filter(Boolean))];

  switch (dashboard) {
    case "egress": {
      return [
        { label: "外联事件", value: String(networkEvents.length), detail: "当前筛选范围内的网络连接", tone: "red", icon: <ActivityIcon /> },
        { label: "外部目标", value: String(uniqueDestinations), detail: "按域名或 IP 去重", tone: "blue", icon: <ShieldIcon /> },
        { label: "代理关联", value: String(proxyCount), detail: "命中企业代理连接", tone: "amber", icon: <CopyIcon /> },
        { label: "涉及账号", value: String(countDistinct(egressActors)), detail: "具有外联行为的账号", tone: "green", icon: <KeyIcon /> }
      ];
    }
    case "remote": {
      const fallbackSessions = countDistinct(remoteEvents.map((event) =>
        eventAttributes(event).session_id || event.event_id || event.id
      ));
      const fallbackAccounts = countDistinct(remoteEvents.map((event) => event.actor?.username));
      const fallbackSSH = countDistinct(remoteEvents
        .filter((event) => eventAttributes(event).protocol === "ssh")
        .map((event) => eventAttributes(event).session_id || event.event_id || event.id));
      const fallbackRDP = countDistinct(remoteEvents
        .filter((event) => eventAttributes(event).protocol === "rdp")
        .map((event) => eventAttributes(event).session_id || event.event_id || event.id));
      return [
        {
          drill: "session", label: "确认回传", value: String(remoteSummary?.sessions ?? fallbackSessions),
          detail: "按 SSH / SFTP / RDP 会话去重", tone: "red", icon: <CopyIcon />
        },
        {
          drill: "bytes", label: "回传流量", value: formatBytes(remoteSummary?.bytes_out_delta ?? returnBytes),
          detail: "当前筛选范围内的回传字节增量", tone: "amber", icon: <ActivityIcon />
        },
        {
          drill: "account", label: "涉及账号", value: String(remoteSummary?.accounts ?? fallbackAccounts),
          detail: "发起回传的服务器账号", tone: "blue", icon: <KeyIcon />
        },
        {
          drill: "protocol", label: "SSH / RDP",
          value: remoteSummary
            ? `${remoteSummary.ssh_sessions} / ${remoteSummary.rdp_sessions}`
            : `${fallbackSSH} / ${fallbackRDP}`,
          detail: "按确认的会话分类", tone: "green", icon: <ServerIcon />
        }
      ];
    }
    case "content": {
      return [
        { label: "内容命中", value: String(contentEvents.length), detail: "已扫描外发内容命中", tone: "red", icon: <BellIcon /> },
        { label: "严重内容", value: String(alerts.filter((alert) => ["critical", "high"].includes(normalizedRisk(alert.severity))).length), detail: "当前告警流中的高优先项", tone: "amber", icon: <ShieldIcon /> },
        { label: "命中规则", value: String(countDistinct(contentRules)), detail: "当前事件涉及的规则数", tone: "blue", icon: <CopyIcon /> },
        { label: "涉及账号", value: String(countDistinct(contentActors)), detail: "命中内容的进程账号", tone: "green", icon: <KeyIcon /> }
      ];
    }
    case "fleet": {
      return [
        { label: "在线资产", value: `${online}/${devices.length}`, detail: "最近保持心跳的服务器", tone: "green", icon: <ServerIcon /> },
        { label: "离线资产", value: String(Math.max(0, devices.length - online)), detail: "需要检查网络或进程状态", tone: "red", icon: <ActivityIcon /> },
        { label: "待完成盘点", value: String(pendingInventory), detail: "尚未返回 sudo 账号基线", tone: pendingInventory ? "amber" : "green", icon: <ShieldIcon /> },
        { label: "客户端版本", value: String(versions.length), detail: latestVersion ? `包含 ${latestVersion}` : "等待客户端上报", tone: "blue", icon: <KeyIcon /> }
      ];
    }
    default: {
      const highAlerts = alerts.filter((alert) => ["critical", "high"].includes(normalizedRisk(alert.severity))).length;
      return [
        { label: "在线资产", value: `${online}/${devices.length}`, detail: "最近 15 分钟内保持心跳", tone: "green", icon: <ServerIcon /> },
        { label: "高风险告警", value: String(highAlerts), detail: "严重与高危告警流", tone: "red", icon: <BellIcon /> },
        { label: "安全事件", value: String(events.length), detail: "当前筛选范围内的原始事件", tone: "blue", icon: <ActivityIcon /> },
        { label: "外部目标", value: String(uniqueDestinations), detail: "外联事件按域名或 IP 去重", tone: "amber", icon: <ShieldIcon /> }
      ];
    }
  }
}

function AssetFocus({
  devices,
  focusDevice,
  inventory,
  onFocus
}: {
  devices: Device[];
  focusDevice: Device;
  inventory: InventoryView;
  onFocus: (id: string) => void;
}) {
  const online = isOnline(focusDevice);
  return (
    <div className="situation-asset-body">
      <div className="situation-asset-tabs" aria-label="焦点资产切换">
        {devices.slice(0, 6).map((device) => {
          const id = deviceId(device);
          return (
            <button
              aria-pressed={deviceId(focusDevice) === id}
              className={deviceId(focusDevice) === id ? "active" : ""}
              key={id}
              onClick={() => onFocus(id)}
              type="button"
            >
              {device.hostname || id}
            </button>
          );
        })}
      </div>
      <div className="situation-asset-heading">
        <span className="server-avatar"><ServerIcon /></span>
        <div>
          <strong>{focusDevice.hostname}</strong>
          <small>{focusDevice.ip || "IP 等待上报"} · {relativeTime(lastSeen(focusDevice))}</small>
        </div>
        <span className={`status-pill ${online ? "online" : "offline"}`}>
          <i className="status-dot" />
          {online ? "在线" : "离线"}
        </span>
      </div>
      <div className="situation-asset-facts">
        <div><span>系统</span><strong>{inventory.os}</strong></div>
        <div><span>防火墙</span><strong>{inventory.firewall}</strong></div>
        <div><span>已安装</span><strong>{inventory.installedPackages}</strong></div>
        <div><span>可见更新</span><strong>{inventory.availableUpdates}</strong></div>
      </div>
      <div className="situation-sudo">
        <span>特权账号</span>
        <div>
          {inventory.sudoAccounts.length > 0
            ? inventory.sudoAccounts.slice(0, 8).map((account) => <code key={account}>{account}</code>)
            : <small>等待首次盘点</small>}
        </div>
      </div>
    </div>
  );
}

function EventFeed({
  items,
  kind,
  total,
  onSelect
}: {
  items: EventRecord[];
  kind: "event" | "log";
  total: number;
  onSelect: (record: EventRecord) => void;
}) {
  if (items.length === 0) {
    return <div className="situation-feed-empty">当前筛选条件下没有{kind === "log" ? "运行日志" : "安全事件"}。</div>;
  }
  return (
    <>
      <div className="situation-feed-table">
        <div className="situation-feed-row situation-feed-row--event situation-feed-row--head" role="row">
          <span>时间</span><span>服务器</span><span>类型</span><span>账号</span><span>摘要</span>
        </div>
        {items.map((event, index) => {
          const risk = eventRisk(event);
          return (
            <button
              aria-label={`查看${eventKindLabel(event.kind)}详情`}
              className="situation-feed-row situation-feed-row--event"
              key={event.event_id || event.id || `${event.device_id}-${event.collected_at}-${index}`}
              onClick={() => onSelect(event)}
              type="button"
            >
              <time dateTime={event.collected_at || event.received_at}>{formatTimestamp(event.collected_at || event.received_at)}</time>
              <span title={event.hostname}>{event.hostname || event.device_id || "—"}</span>
              <span>
                <b className={`situation-risk-tag situation-risk-tag--${risk}`}>{SEVERITY_LABELS[risk]}</b>
                <small>{eventKindLabel(event.kind)}</small>
              </span>
              <span>{eventActorLabel(event)}</span>
              <span title={situationEventSummary(event)}>{situationEventSummary(event)}</span>
            </button>
          );
        })}
      </div>
      <div className="situation-feed-foot">
        当前共 {total} 条，展示最新 {items.length} 条。点击任意一行查看脱敏详情。
      </div>
    </>
  );
}

function AlertFeed({
  items,
  onSelect
}: {
  items: AlertStreamItem[];
  onSelect: (item: AlertStreamItem) => void;
}) {
  if (items.length === 0) {
    return <div className="situation-feed-empty">当前筛选条件下没有安全告警。</div>;
  }
  return (
    <>
      <div className="situation-feed-table">
        <div className="situation-feed-row situation-feed-row--alert situation-feed-row--head" role="row">
          <span>时间</span><span>级别</span><span>类别</span><span>服务器</span><span>账号 / 程序</span><span>目标</span><span>摘要</span>
        </div>
        {items.map((item) => {
          const risk = normalizedRisk(item.severity);
          return (
            <button
              aria-label={`查看告警 ${item.title}`}
              className="situation-feed-row situation-feed-row--alert"
              key={item.id}
              onClick={() => onSelect(item)}
              type="button"
            >
              <time dateTime={item.collected_at}>{formatTimestamp(item.collected_at)}</time>
              <span><b className={`situation-risk-tag situation-risk-tag--${risk}`}>{SEVERITY_LABELS[risk]}</b></span>
              <span>{alertCategoryLabel(item.category)}</span>
              <span title={item.hostname}>{item.hostname || "—"}</span>
              <span>{item.actor || "—"}<small>{item.program_name || item.process || "—"}</small></span>
              <span title={alertTarget(item)}>{alertTarget(item)}</span>
              <span title={item.message}>{item.message}</span>
            </button>
          );
        })}
      </div>
      <div className="situation-feed-foot">
        当前共 {items.length} 条告警。原始告警不做聚合，点击任意一行查看详情。
      </div>
    </>
  );
}
