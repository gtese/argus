import {
  FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useState
} from "react";
import type { ReactNode } from "react";
import { ApiError, api } from "./api";
import { AccountDirectoryPage } from "./AccountDirectory";
import { AlertsPage, WhitelistPage } from "./Operations";
import { AlertStreamPage } from "./AlertStream";
import { SituationDashboard } from "./SituationDashboard";
import { ProcessWhitelistPage } from "./ProcessWhitelist";
import { UserWhitelistPage } from "./UserWhitelist";
import { ContentFindingsPage, FingerprintsPage, RetentionPage } from "./Evidence";
import { DiscoveryPage } from "./Discovery";
import { EgressPage } from "./Egress";
import { ThemeProvider, themeOptions, useTheme } from "./theme";
import { Button } from "./components/ui/button";
import { Badge } from "./components/ui/badge";
import { Card } from "./components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "./components/ui/dialog";
import { Input } from "./components/ui/input";
import {
  ActivityIcon,
  BellIcon,
  CopyIcon,
  KeyIcon,
  LogOutIcon,
  RefreshIcon,
  ServerIcon,
  ShieldIcon
} from "./icons";
import {
  collection,
  deviceId,
  eventActorLabel,
  eventKindLabel,
  eventSummary,
  flattenEvents,
  inventoryFor,
  isOnline,
  lastSeen,
  relativeTime
} from "./normalize";
import type {
  Device,
  EnrollmentToken,
  EventRecord,
  InventoryView,
  OidcStatus,
  SessionUser
} from "./types";

type AuthState = "checking" | "anonymous" | "authenticated" | "unavailable";

export function App() {
  return (
    <ThemeProvider>
      <AppContent />
    </ThemeProvider>
  );
}

function AppContent() {
  const [auth, setAuth] = useState<AuthState>("checking");
  const [user, setUser] = useState<SessionUser | null>(null);
  const [bootError, setBootError] = useState("");
  const [checkAttempt, setCheckAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    setBootError("");
    api
      .me()
      .then((session) => {
        if (!active) return;
        setUser(session);
        setAuth("authenticated");
      })
      .catch((reason) => {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          setAuth("anonymous");
          return;
        }
        setBootError(reason instanceof Error ? reason.message : "平台暂时不可用");
        setAuth("unavailable");
      });
    return () => {
      active = false;
    };
  }, [checkAttempt]);

  if (auth === "checking") {
    return (
      <div className="boot-screen" role="status">
        <div className="brand-mark brand-mark--large">
          <ShieldIcon />
        </div>
        <span>正在验证 Argus 会话...</span>
      </div>
    );
  }

  if (auth === "anonymous") {
    return (
      <LoginScreen
        onAuthenticated={(session) => {
          setUser(session);
          setAuth("authenticated");
        }}
      />
    );
  }

  if (auth === "unavailable") {
    return (
      <div className="boot-screen" role="alert">
        <div className="brand-mark brand-mark--large">
          <ShieldIcon />
        </div>
        <strong>Argus 暂时无法连接</strong>
        <span>{bootError}</span>
        <button
          className="secondary-button"
          onClick={() => {
            setAuth("checking");
            setCheckAttempt((attempt) => attempt + 1);
          }}
          type="button"
        >
          重试连接
        </button>
      </div>
    );
  }

  return (
    <Console
      user={user || { username: "admin" }}
      onSignedOut={() => {
        setUser(null);
        setAuth("anonymous");
      }}
    />
  );
}

function LoginScreen({
  onAuthenticated
}: {
  onAuthenticated: (user: SessionUser) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [oidc, setOidc] = useState<OidcStatus | null>(null);

  useEffect(() => {
    let active = true;
    api
      .oidcStatus()
      .then((status) => {
        if (active) setOidc(status);
      })
      .catch(() => {
        if (active) setOidc(null);
      });
    return () => {
      active = false;
    };
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const session = await api.login(username.trim(), password);
      setPassword("");
      onAuthenticated(session);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "登录失败，请重试");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-page">
      <section className="login-story" aria-label="产品说明">
        <div className="story-glow story-glow--one" />
        <div className="story-glow story-glow--two" />
        <div className="story-content">
          <div className="brand-row">
            <div className="brand-mark">
              <ShieldIcon />
            </div>
            <div>
              <strong className="brand-name">Argus</strong>
              <span className="brand-caption">Data Security Operations</span>
            </div>
          </div>
          <div className="story-copy">
            <p className="eyebrow">DATA SECURITY OPERATIONS</p>
            <h1>看清每一次访问。<br />守住每一台服务器。</h1>
            <p className="story-description">
              Argus 持续盘点 Rocky Linux 主机配置，记录用户、进程与外发行为，
              为安全管理员提供可追溯、可信赖的访问审计视图。
            </p>
          </div>
          <div className="trust-strip">
            <span><i className="status-dot" />只读采集</span>
            <span><i className="status-dot" />mTLS 设备身份</span>
            <span><i className="status-dot" />一期监测审计</span>
          </div>
        </div>
      </section>

      <section className="login-panel">
        <form className="login-card" onSubmit={submit}>
          <div className="mobile-brand">
            <div className="brand-mark">
              <ShieldIcon />
            </div>
            <strong>Argus</strong>
          </div>
          <div className="login-heading">
            <span className="login-kicker">管理员控制台</span>
            <h2>登录 Argus</h2>
            <p>使用本机全局管理员凭据进入平台。</p>
          </div>

          {oidc?.enabled && oidc.login_url ? (
            <>
              <Button asChild className="sso-button w-full" size="lg" variant="outline">
                <a href={oidc.login_url}>使用企业统一身份登录</a>
              </Button>
              <div className="login-divider"><span>或使用本地应急管理员</span></div>
            </>
          ) : null}

          <label className="field">
            <span>管理员账号</span>
            <Input
              autoComplete="username"
              autoFocus
              name="username"
              onChange={(event) => setUsername(event.target.value)}
              placeholder="admin"
              required
              value={username}
            />
          </label>

          <label className="field">
            <span>密码</span>
            <Input
              autoComplete="current-password"
              name="password"
              onChange={(event) => setPassword(event.target.value)}
              placeholder="输入管理员密码"
              required
              type="password"
              value={password}
            />
          </label>

          {error ? (
            <div className="form-error" role="alert">
              {error}
            </div>
          ) : null}

          <Button className="primary-button w-full" disabled={submitting} type="submit">
            {submitting ? "正在登录..." : "进入安全控制台"}
          </Button>

          <p className="login-footnote">
            管理员会话仅保存在受保护的 Cookie 中，平台不会在浏览器存储密码或令牌。
          </p>
        </form>
      </section>
    </main>
  );
}

function Console({
  user,
  onSignedOut
}: {
  user: SessionUser;
  onSignedOut: () => void;
}) {
  const { theme, setTheme } = useTheme();
  const [devices, setDevices] = useState<Device[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [telemetryEvents, setTelemetryEvents] = useState<EventRecord[]>([]);
  const [contentEvents, setContentEvents] = useState<EventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [enrollmentOpen, setEnrollmentOpen] = useState(false);
  const [page, setPage] = useState<
    "overview" | "egress" | "accounts" | "discovery" | "content" | "whitelist" | "process-whitelist" | "user-whitelist" | "alerts" | "remote-return" | "fingerprints" | "retention"
  >("overview");
  const [auditScope, setAuditScope] = useState<"security" | "operations" | "content">("security");

  const load = useCallback(async (background = false) => {
    if (background) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const devicePayload = await api.devices();
      const nextDevices = collection(devicePayload, "devices");
      const [securityPayloads, operationsPayloads, remotePayload] = await Promise.all([
        Promise.all(
          nextDevices.map((device) => api.events(100, deviceId(device), undefined, "security"))
        ),
        Promise.all(
          nextDevices.map((device) => api.events(100, deviceId(device), undefined, "operations"))
        ),
        // Remote-return samples are sparse compared with process/network
        // noise. Load their bounded overview stream independently so a noisy
        // per-device security query cannot hide them from the investigation
        // feed. Authoritative totals come from the server-side summary API.
        api.events(500, undefined, "remote.session.egress", "all")
      ]);
      const collectEvents = (payloads: Awaited<ReturnType<typeof api.events>>[]) => {
        const deduplicated = new Map<string, EventRecord>();
        for (const payload of payloads) {
          for (const event of flattenEvents(payload)) {
            const key =
              event.event_id ||
              event.id ||
              `${event.device_id || ""}:${event.kind || ""}:${event.collected_at || ""}`;
            deduplicated.set(key, event);
          }
        }
        return [...deduplicated.values()];
      };
      setDevices(nextDevices);
      setEvents(collectEvents([...securityPayloads, remotePayload]));
      setTelemetryEvents(collectEvents(operationsPayloads));
      setSelectedId((current) => current || (nextDevices[0] ? deviceId(nextDevices[0]) : null));
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setError(reason instanceof Error ? reason.message : "无法加载平台数据");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 60_000);
    return () => window.clearInterval(timer);
  }, [load]);

  useEffect(() => {
    if (auditScope !== "content") return;
    let active = true;
    void api.events(500, undefined, "content.match", "all")
      .then((payload) => {
        if (!active) return;
        setContentEvents(
          flattenEvents(payload)
            .filter((event) => event.kind === "content.match")
            .sort((left, right) =>
              Date.parse(right.collected_at || right.received_at || "") -
              Date.parse(left.collected_at || left.received_at || "")
            )
        );
      })
      .catch((reason) => {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          onSignedOut();
          return;
        }
        setError(reason instanceof Error ? reason.message : "无法加载内容审计事件");
      });
    return () => {
      active = false;
    };
  }, [auditScope, onSignedOut]);

  const selectedDevice = devices.find((device) => deviceId(device) === selectedId) || null;
  const selectedInventory = selectedDevice
    ? inventoryFor(selectedDevice, events)
    : null;
  const onlineCount = devices.filter((device) => isOnline(device)).length;
  const recentCount = events.filter((event) => {
    const timestamp = Date.parse(event.collected_at || event.received_at || "");
    return Number.isFinite(timestamp) && Date.now() - timestamp <= 86_400_000;
  }).length;
  const pendingInventory = devices.filter((device) => {
    const inventory = inventoryFor(device, events);
    return inventory.sudoAccounts.length === 0;
  }).length;
  const visibleEvents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const source =
      auditScope === "content"
        ? contentEvents
        : auditScope === "operations"
          ? telemetryEvents
          : events;
    return source.filter((event) => {
      if (auditScope === "content" && event.kind !== "content.match") return false;
      if (!needle) return true;
      const haystack = [
        eventKindLabel(event.kind),
        event.hostname,
        event.device_id,
        event.actor?.username,
        event.flow?.domain,
        event.flow?.destination_ip,
        event.content?.content_type,
        event.content?.content_class,
        event.content?.rule_ids?.join(" "),
        event.content?.masked_hash,
        eventSummary(event)
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [auditScope, contentEvents, events, query, telemetryEvents]);

  async function signOut() {
    try {
      await api.logout();
    } finally {
      onSignedOut();
    }
  }

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">跳到主要内容</a>
      <header className="topbar">
        <div className="topbar-brand">
          <div className="brand-mark brand-mark--small">
            <ShieldIcon />
          </div>
          <div>
            <strong>ARGUS</strong>
            <span>Data Security Operations</span>
          </div>
        </div>
        <nav className="topnav" aria-label="主导航">
          <span className="nav-section-label">态势</span>
          <button aria-current={page === "overview" ? "page" : undefined} className={page === "overview" ? "active" : ""} onClick={() => setPage("overview")} type="button">
            态势总览
          </button>
          <button aria-current={page === "egress" ? "page" : undefined} className={page === "egress" ? "active" : ""} onClick={() => setPage("egress")} type="button">
            外发通道
          </button>
          <button aria-current={page === "alerts" ? "page" : undefined} className={page === "alerts" ? "active" : ""} onClick={() => setPage("alerts")} type="button">
            安全告警
          </button>
          <button aria-current={page === "remote-return" ? "page" : undefined} className={page === "remote-return" ? "active" : ""} onClick={() => setPage("remote-return")} type="button">
            回传告警
          </button>
          <button aria-current={page === "content" ? "page" : undefined} className={page === "content" ? "active" : ""} onClick={() => setPage("content")} type="button">
            内容审计
          </button>
          <span className="nav-section-label">资产与策略</span>
          <button aria-current={page === "accounts" ? "page" : undefined} className={page === "accounts" ? "active" : ""} onClick={() => setPage("accounts")} type="button">
            账号目录
          </button>
          <button aria-current={page === "discovery" ? "page" : undefined} className={page === "discovery" ? "active" : ""} onClick={() => setPage("discovery")} type="button">
            扫描部署
          </button>
          <button aria-current={page === "whitelist" ? "page" : undefined} className={page === "whitelist" ? "active" : ""} onClick={() => setPage("whitelist")} type="button">
            外发白名单
          </button>
          <button
            aria-current={page === "process-whitelist" ? "page" : undefined}
            className={page === "process-whitelist" ? "active" : ""}
            onClick={() => setPage("process-whitelist")}
            type="button"
          >
            进程白名单
          </button>
          <button
            aria-current={page === "user-whitelist" ? "page" : undefined}
            className={page === "user-whitelist" ? "active" : ""}
            onClick={() => setPage("user-whitelist")}
            type="button"
          >
            用户白名单
          </button>
          <span className="nav-section-label">数据治理</span>
          <button aria-current={page === "fingerprints" ? "page" : undefined} className={page === "fingerprints" ? "active" : ""} onClick={() => setPage("fingerprints")} type="button">
            指纹库
          </button>
          <button aria-current={page === "retention" ? "page" : undefined} className={page === "retention" ? "active" : ""} onClick={() => setPage("retention")} type="button">
            归档保留
          </button>
        </nav>
        <div className="topbar-actions">
          <label className="theme-switcher">
            <span className="sr-only">选择界面皮肤</span>
            <select aria-label="选择界面皮肤" onChange={(event) => setTheme(event.target.value as typeof theme)} value={theme}>
              {themeOptions.map((option) => (
                <option key={option.id} value={option.id}>{option.label}</option>
              ))}
            </select>
          </label>
          <Button
            aria-label="刷新数据"
            className="icon-button"
            disabled={refreshing}
            onClick={() => void load(true)}
            size="icon"
            title="刷新数据"
            type="button"
            variant="ghost"
          >
            <RefreshIcon className={refreshing ? "spin" : ""} />
          </Button>
          <div className="admin-chip" title={user.username}>
            <span className="avatar">{user.username.slice(0, 1).toUpperCase()}</span>
            <span className="admin-name">{user.display_name || user.username}</span>
          </div>
          <Button className="ghost-button" onClick={() => void signOut()} type="button" variant="ghost">
            <LogOutIcon />
            退出
          </Button>
        </div>
      </header>

      <main className="page" id="main-content" tabIndex={-1}>
        {page === "accounts" ? (
          <AccountDirectoryPage devices={devices} onSignedOut={onSignedOut} />
        ) : page === "egress" ? (
          <EgressPage onSignedOut={onSignedOut} />
        ) : page === "discovery" ? (
          <DiscoveryPage devices={devices} onSignedOut={onSignedOut} />
        ) : page === "whitelist" ? (
          <WhitelistPage onSignedOut={onSignedOut} />
        ) : page === "process-whitelist" ? (
          <ProcessWhitelistPage onSignedOut={onSignedOut} />
        ) : page === "user-whitelist" ? (
          <UserWhitelistPage onSignedOut={onSignedOut} />
        ) : page === "content" ? (
          <ContentFindingsPage devices={devices} onSignedOut={onSignedOut} />
        ) : page === "alerts" ? (
          <AlertsPage devices={devices} onSignedOut={onSignedOut} />
        ) : page === "remote-return" ? (
          <AlertStreamPage
            category="remote_session"
            emptyText="当前没有确认的远程文件回传事件。"
            eyebrow="REMOTE RETURN FILE TRANSFER AUDIT"
            heading="回传告警"
            onSignedOut={onSignedOut}
            subtitle="最新 200 条由 SSH、SFTP 或 RDP 协议证据确认的文件回传原始事件，按采集时间滚动刷新，不做会话聚合。"
          />
        ) : page === "fingerprints" ? (
          <FingerprintsPage onSignedOut={onSignedOut} />
        ) : page === "retention" ? (
          <RetentionPage onSignedOut={onSignedOut} />
        ) : page === "overview" ? (
          <SituationDashboard
            devices={devices}
            events={events}
            logs={telemetryEvents}
            loading={loading}
            refreshing={refreshing}
            error={error}
            onRefresh={() => void load(true)}
            onEnroll={() => setEnrollmentOpen(true)}
            onSignedOut={onSignedOut}
          />
        ) : (
          <>
        <section className="hero-row" id="overview">
          <div>
            <p className="eyebrow eyebrow--dark">SECURITY OVERVIEW</p>
            <h1>运行态势总览</h1>
            <p className="page-subtitle">
              只读监测 Rocky Linux 服务器配置与访问行为，当前处于一期审计模式。
            </p>
          </div>
          <Button
            className="primary-button primary-button--compact"
            onClick={() => setEnrollmentOpen(true)}
            type="button"
            variant="default"
          >
            <KeyIcon />
            接入新服务器
          </Button>
        </section>

        {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

        <section className="metric-grid" aria-label="关键指标">
          <MetricCard
            detail="已完成一次 mTLS 设备注册的服务器"
            icon={<ServerIcon />}
            label="受管服务器"
            tone="blue"
            value={loading ? "—" : String(devices.length)}
          />
          <MetricCard
            detail="最近 15 分钟内保持心跳"
            icon={<ActivityIcon />}
            label="在线客户端"
            tone="green"
            value={loading ? "—" : String(onlineCount)}
          />
          <MetricCard
            detail="采集、连接和系统盘点事件"
            icon={<BellIcon />}
            label="近 24 小时事件"
            tone="violet"
            value={loading ? "—" : String(recentCount)}
          />
          <MetricCard
            detail="尚未返回 sudo 账号盘点"
            icon={<ShieldIcon />}
            label="待完成盘点"
            tone={pendingInventory ? "amber" : "green"}
            value={loading ? "—" : String(pendingInventory)}
          />
        </section>

        <section className="content-grid" id="devices">
          <div className="panel device-panel">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">MANAGED ASSETS</span>
                <h2>受管服务器</h2>
              </div>
              <span className="count-badge">{devices.length} 台</span>
            </div>
            {loading ? (
              <LoadingRows />
            ) : devices.length === 0 ? (
              <EmptyDevices onEnroll={() => setEnrollmentOpen(true)} />
            ) : (
              <div className="device-list">
                <div className="device-list-head">
                  <span>服务器</span>
                  <span>系统 / 内核</span>
                  <span>最近上报</span>
                  <span>状态</span>
                </div>
                {devices.map((device) => {
                  const id = deviceId(device);
                  const online = isOnline(device);
                  const inventory = inventoryFor(device, events);
                  return (
                    <button
                      className={`device-row ${selectedId === id ? "selected" : ""}`}
                      key={id}
                      onClick={() => setSelectedId(id)}
                      type="button"
                    >
                      <span className="device-primary">
                        <span className="server-avatar"><ServerIcon /></span>
                        <span>
                          <strong>{device.hostname}</strong>
                          <small>{device.ip || "IP 等待上报"}</small>
                        </span>
                      </span>
                      <span>
                        <strong>{inventory.os}</strong>
                        <small>{inventory.kernel}</small>
                      </span>
                      <span>
                        <strong>{relativeTime(lastSeen(device))}</strong>
                        <small>{device.agent_version ? `Agent ${device.agent_version}` : "客户端已注册"}</small>
                      </span>
                      <Badge className={`status-pill ${online ? "online" : "offline"}`} variant={online ? "success" : "secondary"}>
                        <i className="status-dot" />
                        {online ? "在线" : "离线"}
                      </Badge>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <aside className="panel detail-panel">
            {selectedDevice && selectedInventory ? (
              <DeviceDetail device={selectedDevice} inventory={selectedInventory} />
            ) : (
              <div className="detail-empty">
                <div className="empty-orbit"><ShieldIcon /></div>
                <h3>等待第一台服务器</h3>
                <p>生成一次性注册令牌，在服务器上完成客户端注册后，配置与访问事件会显示在这里。</p>
              </div>
            )}
          </aside>
        </section>

        <section className="panel audit-panel" id="audit">
          <div className="panel-heading panel-heading--wrap">
            <div>
              <span className="panel-kicker">SECURITY AUDIT EVENTS</span>
              <h2>安全审计事件</h2>
            </div>
            <div className="audit-controls">
              <div className="filter-tabs" aria-label="事件范围筛选">
                <button
                  className={`filter-tab ${auditScope === "security" ? "active" : ""}`}
                  onClick={() => setAuditScope("security")}
                  type="button"
                >
                  安全相关
                </button>
                <button
                  aria-label={`运行遥测 ${telemetryEvents.length} 条`}
                  className={`filter-tab ${auditScope === "operations" ? "active" : ""}`}
                  onClick={() => setAuditScope("operations")}
                  type="button"
                >
                  运行遥测 {telemetryEvents.length}
                </button>
                <button
                  className={`filter-tab ${auditScope === "content" ? "active" : ""}`}
                  onClick={() => setAuditScope("content")}
                  type="button"
                >
                  内容命中
                </button>
              </div>
              <label className="search-box">
                <span className="sr-only">筛选事件</span>
                <Input
                  className="h-10"
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="按服务器、账号、域名、规则或进程筛选"
                  value={query}
                />
              </label>
            </div>
          </div>
          {loading ? (
            <LoadingRows />
          ) : visibleEvents.length === 0 ? (
            <div className="table-empty">
              {auditScope === "security"
                ? "当前没有需要安全运营关注的行为；正常运行遥测已与安全审计分开。"
                : auditScope === "operations"
                  ? "当前时间窗口内没有运行遥测记录。"
                  : "暂无匹配的敏感内容审计事件。"}
            </div>
          ) : (
            <div className="event-table-wrap">
              <table className="event-table">
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>服务器</th>
                    <th>事件</th>
                    <th>账号</th>
                    <th>摘要</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleEvents.map((event, index) => (
                    <tr key={event.event_id || event.id || `${event.device_id}-${index}`}>
                      <td>
                        <time dateTime={event.collected_at || event.received_at}>
                          {formatTimestamp(event.collected_at || event.received_at)}
                        </time>
                      </td>
                      <td>{event.hostname || hostnameFor(event.device_id, devices)}</td>
                      <td>
                        <span className={`event-tag event-tag--${eventTone(event.kind)}`}>
                          {eventKindLabel(event.kind)}
                        </span>
                      </td>
                      <td>{eventActorLabel(event)}</td>
                      <td className="event-summary">{eventSummary(event)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
          </>
        )}
      </main>

      {enrollmentOpen ? (
        <EnrollmentDialog
          onClose={() => setEnrollmentOpen(false)}
          onSignedOut={onSignedOut}
        />
      ) : null}
    </div>
  );
}

function MetricCard({
  icon,
  label,
  value,
  detail,
  tone
}: {
  icon: ReactNode;
  label: string;
  value: string;
  detail: string;
  tone: "blue" | "green" | "violet" | "amber";
}) {
  return (
    <Card className={`metric-card metric-card--${tone}`}>
      <div className="metric-icon">{icon}</div>
      <div>
        <span className="metric-label">{label}</span>
        <strong className="metric-value">{value}</strong>
        <p>{detail}</p>
      </div>
    </Card>
  );
}

function DeviceDetail({
  device,
  inventory
}: {
  device: Device;
  inventory: InventoryView;
}) {
  const online = isOnline(device);
  return (
    <div className="device-detail">
      <div className="detail-heading">
        <div className="server-avatar server-avatar--large"><ServerIcon /></div>
        <div>
          <span className="panel-kicker">DEVICE PROFILE</span>
          <h2>{device.hostname}</h2>
          <p>{device.ip || "未上报 IP"} · {inventory.os}</p>
        </div>
        <Badge className={`status-pill ${online ? "online" : "offline"}`} variant={online ? "success" : "secondary"}>
          <i className="status-dot" />
          {online ? "在线" : "离线"}
        </Badge>
      </div>

      <div className="detail-grid">
        <DetailItem label="内核版本" value={inventory.kernel} />
        <DetailItem label="客户端版本" value={device.agent_version || "等待上报"} />
        <DetailItem label="最近心跳" value={relativeTime(lastSeen(device))} />
        <DetailItem label="重启状态" value={inventory.rebootRequired} />
      </div>

      <InventorySection title="sudo / root 等价账号" count={inventory.sudoAccounts.length}>
        {inventory.sudoAccounts.length > 0 ? (
          <div className="token-cloud">
            {inventory.sudoAccounts.map((account) => (
              <span className="account-chip" key={account}>{account}</span>
            ))}
          </div>
        ) : (
          <p className="muted-copy">等待客户端完成首次账号盘点。</p>
        )}
      </InventorySection>

      <InventorySection title="主机防火墙">
        <div className="inventory-line">
          <span className={`mini-state ${inventory.firewall.includes("运行中") ? "positive" : ""}`}>
            {inventory.firewall}
          </span>
        </div>
        {inventory.firewallRules.length > 0 ? (
          <div className="token-cloud">
            {inventory.firewallRules.slice(0, 8).map((rule) => (
              <span className="rule-chip" key={rule}>{rule}</span>
            ))}
          </div>
        ) : null}
      </InventorySection>

      <InventorySection title="补丁与软件包">
        <div className="detail-grid detail-grid--compact">
          <DetailItem label="已安装软件包" value={inventory.installedPackages} />
          <DetailItem label="可见安全更新" value={inventory.availableUpdates} />
        </div>
      </InventorySection>

      {inventory.mounts.length > 0 ? (
        <InventorySection title="磁盘挂载摘要">
          <div className="token-cloud">
            {inventory.mounts.slice(0, 10).map((mount) => (
              <span className="rule-chip" key={mount}>{mount}</span>
            ))}
          </div>
        </InventorySection>
      ) : null}
    </div>
  );
}

function InventorySection({
  title,
  count,
  children
}: {
  title: string;
  count?: number;
  children: ReactNode;
}) {
  return (
    <section className="inventory-section">
      <div className="inventory-heading">
        <h3>{title}</h3>
        {typeof count === "number" ? <span>{count}</span> : null}
      </div>
      {children}
    </section>
  );
}

function DetailItem({ label, value }: { label: string; value: string }) {
  return (
    <div className="detail-item">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function EmptyDevices({ onEnroll }: { onEnroll: () => void }) {
  return (
    <div className="empty-device-card">
      <div className="empty-orbit"><ServerIcon /></div>
      <h3>还没有受管服务器</h3>
      <p>创建一个一次性注册令牌，然后在 Rocky Linux 8 服务器上运行客户端接入命令。</p>
      <Button className="secondary-button" onClick={onEnroll} type="button" variant="secondary">
        <KeyIcon />
        创建注册令牌
      </Button>
    </div>
  );
}

function EnrollmentDialog({
  onClose,
  onSignedOut
}: {
  onClose: () => void;
  onSignedOut: () => void;
}) {
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState("");

  const createToken = useCallback(async () => {
    setLoading(true);
    setError("");
    setCopied(false);
    setCopyError("");
    try {
      setToken(await api.createEnrollmentToken());
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setError(reason instanceof Error ? reason.message : "无法创建注册令牌");
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void createToken();
  }, [createToken]);

  const command = token
    ? [
        "set -euo pipefail",
        'tmpdir="$(mktemp -d)"',
        'trap \'rm -rf "$tmpdir"\' EXIT',
        "curl -kfsSL https://sec.tri.local/downloads/tri.local_ca.crt \\",
        '  -o "$tmpdir/tri.local_ca.crt"',
        'printf \'%s  tri.local_ca.crt\\n\' "522b76da2b540fecc6452f076ec00d6d674c9c034d522ac3e3c0d6def7794c98" | (cd "$tmpdir" && sha256sum -c -)',
        'sudo install -d -m 0755 /etc/pki/ca-trust/source/anchors',
        'sudo install -m 0644 "$tmpdir/tri.local_ca.crt" /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt',
        "sudo update-ca-trust extract",
        "curl -fsSL https://sec.tri.local/downloads/argus-agent \\",
        '  -o "$tmpdir/argus-agent"',
        "curl -fsSL https://sec.tri.local/downloads/argus-agent.sha256 \\",
        '  -o "$tmpdir/argus-agent.sha256"',
        '(cd "$tmpdir" && sha256sum -c argus-agent.sha256)',
        "curl -fsSL https://sec.tri.local/downloads/argus-agent.service \\",
        '  -o "$tmpdir/argus-agent.service"',
        'sudo install -m 0755 "$tmpdir/argus-agent" /usr/local/bin/argus-agent',
        'sudo install -m 0644 "$tmpdir/argus-agent.service" /etc/systemd/system/argus-agent.service',
        "sudo install -d -m 0700 /var/lib/argus-agent",
        'read -rsp "粘贴一次性注册令牌并按回车: " ARGUS_TOKEN; echo',
        'printf \'%s\' "$ARGUS_TOKEN" | sudo /usr/local/bin/argus-agent enroll \\',
        "  --server https://sec.tri.local \\",
        "  --ca-file /etc/pki/ca-trust/source/anchors/argus-tri-ca.crt \\",
        "  --state-dir /var/lib/argus-agent",
        "unset ARGUS_TOKEN",
        "sudo systemctl daemon-reload",
        "sudo systemctl enable --now argus-agent"
      ].join("\n")
    : "";

  async function copy() {
    if (!command) return;
    try {
      await navigator.clipboard.writeText(command);
      setCopyError("");
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
      setCopyError("浏览器拒绝访问剪贴板，请手动选择命令文本。");
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="enrollment-dialog-card">
        <DialogHeader>
          <div className="modal-icon"><KeyIcon /></div>
          <span className="panel-kicker">ONE-TIME ENROLLMENT</span>
          <DialogTitle id="enrollment-title">接入第一台服务器</DialogTitle>
          <DialogDescription className="modal-description">
          令牌只能使用一次，请仅在当前安装窗口展示，不要粘贴到工单、聊天或文档中。
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="modal-loading">正在签发一次性注册令牌...</div>
        ) : error ? (
          <div className="banner banner--error" role="alert">{error}</div>
        ) : token ? (
          <>
            <div className="token-card">
              <div>
                <span>一次性令牌</span>
                <strong>{token.token}</strong>
              </div>
              <span className="expiry">有效至 {formatTimestamp(token.expires_at)}</span>
            </div>

            <div className="command-card">
              <div className="command-heading">
                <span>在目标 Rocky Linux 8 服务器上执行</span>
                <Button className="copy-button" onClick={() => void copy()} size="sm" type="button" variant="secondary">
                  <CopyIcon />
                  {copied ? "已复制" : "复制命令"}
                </Button>
              </div>
              <pre><code>{command}</code></pre>
              {copyError ? <div className="banner banner--error" role="alert">{copyError}</div> : null}
            </div>

            <div className="modal-notes">
              <span><i />客户端会本机生成私钥，私钥不会上传</span>
              <span><i />接入后以只读方式采集系统配置</span>
              <span><i />不会修改防火墙、账号或补丁配置</span>
            </div>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function LoadingRows() {
  return (
    <div className="loading-rows" aria-label="正在加载">
      <span />
      <span />
      <span />
    </div>
  );
}

function hostnameFor(deviceIdValue: string | undefined, devices: Device[]) {
  if (!deviceIdValue) return "Unknown";
  return devices.find((device) => deviceId(device) === deviceIdValue)?.hostname || deviceIdValue.slice(0, 8);
}

function eventTone(kind?: string) {
  if (kind?.startsWith("inventory.")) return "inventory";
  if (kind === "content.match") return "alert";
  if (kind === "client.degraded") return "warn";
  return "activity";
}

function formatTimestamp(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  }).format(date);
}
