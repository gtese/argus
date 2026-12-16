import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import { CloseIcon, KeyIcon, RefreshIcon, ServerIcon, ShieldIcon } from "./icons";
import { isOnline } from "./normalize";
import { useDialogFocus } from "./useDialogFocus";
import type {
  DeploymentRecord,
  Device,
  SavedCredential,
  ScanHost,
  ScanRun,
  ScanScope
} from "./types";

type DiscoveryTab = "scan" | "deployments" | "credentials";
type SudoMode = "nopasswd" | "same_password" | "sudo_password";

function unwrapList<T>(
  payload: T[] | Record<string, unknown> | null | undefined,
  keys: string[]
): T[] {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return [];
  for (const key of keys) {
    const value = (payload as Record<string, unknown>)[key];
    if (Array.isArray(value)) return value as T[];
  }
  return [];
}

function errorMessage(reason: unknown, fallback: string) {
  return reason instanceof Error ? reason.message : fallback;
}

function isSignedOut(reason: unknown, onSignedOut: () => void) {
  if (reason instanceof ApiError && reason.status === 401) {
    onSignedOut();
    return true;
  }
  return false;
}

function shortFingerprint(value?: string) {
  if (!value) return "未获取";
  if (value.length <= 28) return value;
  return `${value.slice(0, 16)}…${value.slice(-12)}`;
}

function formatTime(value?: string) {
  if (!value) return "—";
  const time = new Date(value);
  if (Number.isNaN(time.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  }).format(time);
}

function statusLabel(status?: string) {
  const labels: Record<string, string> = {
    queued: "排队中",
    pending: "等待执行",
    running: "执行中",
    succeeded: "已完成",
    success: "已完成",
    completed: "已完成",
    failed: "失败",
    cancelled: "已取消",
    deploying: "部署中",
    verifying: "校验中",
    installing: "安装中",
    enrolled: "已接入",
    reachable: "可达",
    unreachable: "不可达"
  };
  return status ? labels[status.toLowerCase()] || status : "未知";
}

function toneForStatus(status?: string) {
  const current = (status || "").toLowerCase();
  if (["succeeded", "success", "completed", "enrolled", "reachable", "online"].includes(current)) {
    return "online";
  }
  if (["failed", "cancelled", "unreachable", "offline"].includes(current)) return "offline";
  return "neutral";
}

function portsOf(host: ScanHost): string {
  if (Array.isArray(host.open_ports)) return host.open_ports.map(String).join(", ");
  if (Array.isArray(host.ports)) return host.ports.map(String).join(", ");
  if (host.ports && typeof host.ports === "object") {
    return Object.entries(host.ports)
      .filter(([, value]) => value !== false && value !== 0 && value !== "closed")
      .map(([port]) => port)
      .join(", ");
  }
  return host.ssh_available || host.ssh_open ? String(host.ssh_port || 22) : "";
}

function hostAddress(host: ScanHost) {
  return host.address || host.ip || "未知地址";
}

function hostName(host: ScanHost) {
  return host.hostname || hostAddress(host);
}

function fingerprintOf(host: ScanHost) {
  return host.host_key_fingerprint || host.ssh_host_key_fingerprint || "";
}

function hostReachable(host: ScanHost) {
  return host.reachable ?? ["reachable", "online"].includes((host.status || "").toLowerCase());
}

function hostSSHAvailable(host: ScanHost) {
  return host.ssh_available ?? host.ssh_open ?? Boolean(host.ssh_port);
}

function normalizeSudoMode(value?: string): SudoMode {
  if (value === "nopasswd") return "nopasswd";
  if (value === "sudo_password" || value === "separate_password") return "sudo_password";
  return "same_password";
}

export function DiscoveryPage({
  devices = [],
  onSignedOut
}: {
  devices?: Device[];
  onSignedOut: () => void;
}) {
  const [tab, setTab] = useState<DiscoveryTab>("scan");
  const [scopes, setScopes] = useState<ScanScope[]>([]);
  const [runs, setRuns] = useState<ScanRun[]>([]);
  const [hosts, setHosts] = useState<ScanHost[]>([]);
  const [scanPolicy, setScanPolicy] = useState({
    excludedIps: [] as string[],
    platformIp: "",
    ports: [] as number[],
    maxHosts: 0,
    ratePerSecond: 0
  });
  const [deployments, setDeployments] = useState<DeploymentRecord[]>([]);
  const [credentials, setCredentials] = useState<SavedCredential[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [scanScopeId, setScanScopeId] = useState("");
  const [startingScan, setStartingScan] = useState(false);
  const [deployHost, setDeployHost] = useState<ScanHost | null>(null);
  const [rotateCredential, setRotateCredential] = useState<SavedCredential | null>(null);
  const managedByAddress = useMemo(
    () => new Map(devices.filter((device) => device.ip).map((device) => [device.ip as string, device])),
    [devices]
  );
  const savedCredentialAddresses = useMemo(
    () => new Set(
      credentials
        .map((credential) => credential.host || credential.hostname || credential.address || "")
        .filter(Boolean)
    ),
    [credentials]
  );

  const load = useCallback(async (background = false) => {
    if (background) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const [scopePayload, runPayload, deploymentPayload, credentialPayload] =
        await Promise.all([
          api.scanScopes(),
          api.scanRuns(),
          api.deployments(),
          api.credentials()
        ]);
      const nextScopes = unwrapList<ScanScope | string>(scopePayload, ["scopes", "items"])
        .map((scope) => typeof scope === "string" ? { cidr: scope, enabled: true } : scope);
      if (scopePayload && typeof scopePayload === "object" && !Array.isArray(scopePayload)) {
        const policyPayload = scopePayload as Record<string, unknown>;
        setScanPolicy({
          excludedIps: Array.isArray(policyPayload.excluded_ips)
            ? policyPayload.excluded_ips.map(String)
            : [],
          platformIp: typeof policyPayload.platform_ip === "string" ? policyPayload.platform_ip : "",
          ports: Array.isArray(policyPayload.ports)
            ? policyPayload.ports.map(Number).filter((port) => Number.isFinite(port))
            : [],
          maxHosts: Number(policyPayload.max_hosts || 0),
          ratePerSecond: Number(
            policyPayload.connections_per_second ??
            policyPayload.hosts_per_second ??
            policyPayload.rate_per_second ??
            0
          )
        });
      }
      const nextRuns = unwrapList<ScanRun>(runPayload, ["runs", "items"]);
      const latestID = nextRuns[0]?.id;
      const nextHosts = latestID
        ? unwrapList<ScanHost>(await api.scanHosts(latestID), ["hosts", "items"])
        : [];
      setScopes(nextScopes);
      setRuns(nextRuns);
      setHosts(nextHosts);
      setDeployments(unwrapList<DeploymentRecord>(deploymentPayload, ["deployments", "items"]));
      setCredentials(unwrapList<SavedCredential>(credentialPayload, ["credentials", "items"]));
      setScanScopeId((current) =>
        nextScopes.some((scope) => (scope.id || scope.cidr) === current)
          ? current
          : nextScopes[0]?.id || nextScopes[0]?.cidr || ""
      );
    } catch (reason) {
      if (!isSignedOut(reason, onSignedOut)) {
        setError(errorMessage(reason, "无法加载扫描与部署数据"));
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 30_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const selectedScope = useMemo(
    () => scopes.find((scope) => (scope.id || scope.cidr) === scanScopeId),
    [scanScopeId, scopes]
  );

  async function submitScan(event: FormEvent) {
    event.preventDefault();
    if (!scanScopeId) {
      setError("请选择已登记范围。");
      return;
    }
    setStartingScan(true);
    setError("");
    setNotice("");
    try {
      const result = await api.startScan({
        scope_cidr: selectedScope?.cidr || scanScopeId
      });
      const run = "run" in result && result.run ? result.run : (result as ScanRun);
      setNotice(`扫描任务已创建：${run.id}`);
      await load(true);
      setTab("scan");
    } catch (reason) {
      if (!isSignedOut(reason, onSignedOut)) {
        setError(errorMessage(reason, "创建扫描任务失败"));
      }
    } finally {
      setStartingScan(false);
    }
  }

  async function removeCredential(credential: SavedCredential) {
    if (!window.confirm(`确认删除已保存的 SSH 凭据“${credential.label || credential.username || credential.id}”？`)) {
      return;
    }
    const reason = window.prompt("请输入删除原因（必填，将写入审计日志）：")?.trim();
    if (!reason) {
      setError("删除已保存凭据必须填写原因。");
      return;
    }
    setError("");
    try {
      await api.deleteCredential(credential.id, reason);
      setCredentials((current) => current.filter((item) => item.id !== credential.id));
      setNotice("已删除保存的凭据，凭据不可恢复。");
    } catch (cause) {
      if (!isSignedOut(cause, onSignedOut)) {
        setError(errorMessage(cause, "删除已保存凭据失败"));
      }
    }
  }

  async function setCredentialReuseScope(credential: SavedCredential) {
    const allowed = !credential.reuse_allowed;
    const reason = window.prompt(
      allowed
        ? "启用后，该凭据可在管理员逐次确认后用于其他已登记扫描主机。请输入启用原因（必填）："
        : "请输入取消跨主机复用的原因（必填）："
    )?.trim();
    if (!reason) {
      setError("变更凭据复用范围必须填写原因。");
      return;
    }
    setError("");
    try {
      const updated = await api.setCredentialReuse(credential.id, allowed, reason);
      setCredentials((current) => current.map((item) => item.id === updated.id ? updated : item));
      setNotice(allowed ? "已允许该凭据在逐次确认后跨主机复用，并写入审计。" : "已取消该凭据的跨主机复用范围。");
    } catch (cause) {
      if (!isSignedOut(cause, onSignedOut)) {
        setError(errorMessage(cause, "更新凭据复用范围失败"));
      }
    }
  }

  const latestRun = runs[0];

  return (
    <div className="operations-page discovery-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">DISCOVERY &amp; ENROLLMENT</p>
          <h1>网段扫描与主动部署</h1>
          <p className="page-subtitle">
            只探测已登记的企业内部范围，并由管理员主动部署签名 Argus 客户端。平台不会尝试口令或利用漏洞。
          </p>
        </div>
        <button
          className="secondary-button"
          disabled={refreshing}
          onClick={() => void load(true)}
          type="button"
        >
          <RefreshIcon className={refreshing ? "spin" : ""} />
          刷新
        </button>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {notice ? <div className="banner banner--success" role="status">{notice}</div> : null}

      <div className="discovery-tabs" role="tablist" aria-label="扫描与部署">
        <button
          aria-selected={tab === "scan"}
          className={tab === "scan" ? "active" : ""}
          onClick={() => setTab("scan")}
          role="tab"
          type="button"
        >
          <ServerIcon />
          扫描与主机
        </button>
        <button
          aria-selected={tab === "deployments"}
          className={tab === "deployments" ? "active" : ""}
          onClick={() => setTab("deployments")}
          role="tab"
          type="button"
        >
          <ShieldIcon />
          部署任务
          {deployments.some((item) => ["queued", "pending", "running", "deploying"].includes(item.status)) ? (
            <span className="nav-counter">进行中</span>
          ) : null}
        </button>
        <button
          aria-selected={tab === "credentials"}
          className={tab === "credentials" ? "active" : ""}
          onClick={() => setTab("credentials")}
          role="tab"
          type="button"
        >
          <KeyIcon />
          已保存凭据
          <span className="nav-counter">{credentials.length}</span>
        </button>
      </div>

      {loading ? (
        <div className="operations-loading" role="status">正在加载扫描与部署数据…</div>
      ) : null}

      {tab === "scan" ? (
        <>
          <section className="panel operations-form-panel">
            <div className="panel-heading panel-heading--wrap">
              <div>
                <span className="panel-kicker">REGISTERED SCOPES</span>
                <h2>登记扫描范围</h2>
              </div>
              <span className="status-pill neutral">已登记 {scopes.length} 个范围</span>
            </div>

            <div className="banner banner--info" aria-label="扫描运行限制">
              <strong>服务端实际限制：</strong>
              <span>探测端口 {scanPolicy.ports.length ? scanPolicy.ports.join(" / ") : "按服务端配置"}</span>
              <span> · 最大主机数 {scanPolicy.maxHosts || "按服务端配置"}</span>
              <span> · 连接速率 {scanPolicy.ratePerSecond ? `${scanPolicy.ratePerSecond}/秒` : "按服务端配置"}</span>
              <span> · 排除 {scanPolicy.excludedIps.length ? scanPolicy.excludedIps.join(", ") : "无额外地址"}</span>
              {scanPolicy.platformIp ? <span> · 平台自身 {scanPolicy.platformIp}</span> : null}
            </div>

            <div className="scope-grid">
              {scopes.length === 0 ? (
                <div className="table-empty">当前没有已登记的扫描范围。</div>
              ) : scopes.map((scope) => (
                <article className="scope-card" key={scope.id || scope.cidr}>
                  <div className="scope-card-top">
                    <span className="scope-icon"><ServerIcon /></span>
                    <span className={`status-pill ${scope.enabled === false ? "offline" : "online"}`}>
                      {scope.enabled === false ? "已停用" : "允许扫描"}
                    </span>
                  </div>
                  <strong>{scope.cidr}</strong>
                  <span>{scope.label || "内部管理网段"}</span>
                  <small>
                    最近扫描：{formatTime(scope.last_scan_at)}
                    {scope.exclusions?.length ? ` · 排除 ${scope.exclusions.length} 项` : ""}
                  </small>
                </article>
              ))}
            </div>

            <form className="operations-form discovery-scan-form" onSubmit={(event) => void submitScan(event)}>
              <label className="field">
                <span>扫描范围</span>
                <select
                  aria-label="扫描范围"
                  onChange={(event) => setScanScopeId(event.target.value)}
                  value={scanScopeId}
                >
                  {scopes.map((scope) => (
                    <option
                      disabled={scope.enabled === false}
                      key={scope.id || scope.cidr}
                      value={scope.id || scope.cidr}
                    >
                      {scope.cidr} {scope.label ? `— ${scope.label}` : ""}
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="primary-button"
                disabled={startingScan || !scanScopeId}
                type="submit"
              >
                {startingScan ? "正在创建…" : "开始受限扫描"}
              </button>
            </form>
            <p className="field-hint">
              {selectedScope
                ? `仅探测 ${selectedScope.cidr} 中的主机存活和 SSH 服务；不进行口令尝试、漏洞利用或深度指纹扫描。`
                : "扫描任务将执行速率、并发和超时限制。"}
            </p>
          </section>

          <section className="panel operations-table-panel">
            <div className="panel-heading panel-heading--wrap">
              <div>
                <span className="panel-kicker">DISCOVERED HOSTS</span>
                <h2>发现的主机</h2>
              </div>
              <span className="muted-count">{hosts.length} 台</span>
            </div>
            <div className="operations-table-wrap">
              <table className="operations-table">
                <thead>
                  <tr>
                    <th>地址 / 主机名</th>
                    <th>纳管状态</th>
                    <th>存活</th>
                    <th>SSH</th>
                    <th>开放服务</th>
                    <th>主机密钥指纹</th>
                    <th>最近发现</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {hosts.length === 0 ? (
                    <tr><td className="table-empty" colSpan={8}>尚无扫描结果。</td></tr>
                  ) : hosts.map((host) => {
                    const reachable = hostReachable(host);
                    const sshAvailable = hostSSHAvailable(host);
                    const hasHostKey = Boolean(fingerprintOf(host));
                    const address = hostAddress(host);
                    const managed = managedByAddress.get(address);
                    const lastDeployment = deployments.find(
                      (deployment) =>
                        (deployment.address || deployment.host || deployment.ip) === address
                    );
                    const deploymentActive = lastDeployment
                      ? ["queued", "pending", "running", "deploying", "verifying", "installing"].includes(
                          (lastDeployment.status || "").toLowerCase()
                        )
                      : false;
                    const previouslyDeployed = Boolean(
                      managed ||
                      deployments.some(
                        (deployment) =>
                          (deployment.address || deployment.host || deployment.ip) === address &&
                          ["succeeded", "success", "completed"].includes(
                            (deployment.status || "").toLowerCase()
                          )
                      )
                    );
                    const deploymentUnavailableReason = !reachable
                      ? "主机不可达"
                      : !sshAvailable
                        ? "SSH 服务未开放"
                        : !hasHostKey
                          ? "尚未获取主机密钥指纹"
                          : deploymentActive
                            ? "该主机已有部署任务正在执行"
                          : "";
                    return (
                      <tr
                        className={managed ? "discovered-host--managed" : undefined}
                        key={host.id || `${host.run_id || "latest"}:${address}`}
                      >
                        <td>
                          <strong>{address}</strong>
                          <small>
                            {host.hostname || "尚未识别主机名"}
                            {savedCredentialAddresses.has(address) ? " · 已保存凭据" : ""}
                          </small>
                        </td>
                        <td>
                          {managed ? (
                            <div className="discovery-managed-state">
                              <span className={`status-pill ${isOnline(managed) ? "online" : "offline"}`}>
                                {isOnline(managed) ? "已纳管 · 在线" : "已纳管 · 离线"}
                              </span>
                              <small>Agent {managed.agent_version || "版本未知"}</small>
                            </div>
                          ) : deploymentActive ? (
                            <span className="status-pill neutral">部署进行中</span>
                          ) : previouslyDeployed ? (
                            <span className="status-pill offline">已部署 · 未上线</span>
                          ) : (
                            <span className="status-pill neutral">未纳管</span>
                          )}
                        </td>
                        <td><span className={`status-pill ${reachable ? "online" : "offline"}`}>{statusLabel(reachable ? "reachable" : host.status || "unreachable")}</span></td>
                        <td>{sshAvailable ? `TCP ${host.ssh_port || 22}` : "未开放"}</td>
                        <td><span className="port-list">{portsOf(host) || "—"}</span></td>
                        <td>
                          <code className="fingerprint" title={fingerprintOf(host)}>
                            {shortFingerprint(fingerprintOf(host))}
                          </code>
                        </td>
                        <td>{formatTime(host.scanned_at || host.observed_at || host.last_seen_at || host.first_seen_at)}</td>
                        <td>
                          <button
                            className="secondary-button compact"
                            disabled={Boolean(deploymentUnavailableReason)}
                            onClick={() => setDeployHost(host)}
                            title={deploymentUnavailableReason || "主动部署客户端"}
                            type="button"
                          >
                            {deploymentActive ? "部署进行中" : previouslyDeployed ? "重新部署" : "主动部署"}
                          </button>
                          {deploymentUnavailableReason ? (
                            <small>{deploymentUnavailableReason}</small>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel operations-table-panel">
            <div className="panel-heading panel-heading--wrap">
              <div>
                <span className="panel-kicker">SCAN HISTORY</span>
                <h2>扫描任务记录</h2>
              </div>
              {latestRun ? <span className="muted-count">最近：{statusLabel(latestRun.status)}</span> : null}
            </div>
            <div className="operations-table-wrap">
              <table className="operations-table">
                <thead>
                  <tr>
                    <th>范围</th>
                    <th>状态</th>
                    <th>开始时间</th>
                    <th>完成时间</th>
                    <th>存活 / 发现</th>
                    <th>结果</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.length === 0 ? (
                    <tr><td className="table-empty" colSpan={6}>尚无扫描记录。</td></tr>
                  ) : runs.map((run) => (
                    <tr key={run.id}>
                      <td><strong>{run.scope_cidr || run.cidr || run.scope_id || "已登记范围"}</strong></td>
                      <td><span className={`status-pill ${toneForStatus(run.status)}`}>{statusLabel(run.status)}</span></td>
                      <td>{formatTime(run.started_at)}</td>
                      <td>{formatTime(run.completed_at || run.finished_at)}</td>
                      <td>
                        {run.reachable_hosts ?? run.hosts_up ?? "—"} / {run.total_hosts ?? run.discovered_hosts ?? run.scanned_hosts ?? "—"}
                      </td>
                      <td>{run.error || run.message || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : null}

      {tab === "deployments" ? (
        <section className="panel operations-table-panel">
          <div className="panel-heading panel-heading--wrap">
            <div>
              <span className="panel-kicker">DEPLOYMENT JOBS</span>
              <h2>客户端部署任务</h2>
            </div>
            <span className="muted-count">{deployments.length} 个任务</span>
          </div>
          <div className="operations-table-wrap">
            <table className="operations-table">
              <thead>
                <tr>
                  <th>目标主机</th>
                  <th>状态</th>
                  <th>阶段</th>
                  <th>主机密钥</th>
                  <th>开始时间</th>
                  <th>完成时间</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                {deployments.length === 0 ? (
                  <tr><td className="table-empty" colSpan={7}>尚无部署任务。</td></tr>
                ) : deployments.map((deployment) => (
                  <tr key={deployment.id}>
                    <td>
                      <strong>{deployment.hostname || deployment.address || deployment.host || deployment.ip || deployment.id}</strong>
                      <small>{deployment.address || deployment.host || deployment.ip || ""}</small>
                    </td>
                    <td><span className={`status-pill ${toneForStatus(deployment.status)}`}>{statusLabel(deployment.status)}</span></td>
                    <td>{deployment.phase || "—"}</td>
                    <td><code className="fingerprint">{shortFingerprint(deployment.ssh_host_key_fingerprint || deployment.expected_host_key_fingerprint)}</code></td>
                    <td>{formatTime(deployment.started_at || deployment.created_at)}</td>
                    <td>{formatTime(deployment.completed_at || deployment.finished_at || deployment.updated_at)}</td>
                    <td>{deployment.error || deployment.message || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {tab === "credentials" ? (
        <section className="panel operations-table-panel">
          <div className="panel-heading panel-heading--wrap">
            <div>
              <span className="panel-kicker">ENCRYPTED VAULT</span>
              <h2>已保存的部署凭据</h2>
            </div>
            <span className="status-pill neutral">仅显示元数据 · 不提供导出</span>
          </div>
          <div className="operations-table-wrap">
            <table className="operations-table">
              <thead>
                <tr>
                  <th>标签</th>
                  <th>目标 / 用户</th>
                  <th>认证类型</th>
                  <th>复用范围</th>
                  <th>最近使用</th>
                  <th>创建 / 轮换</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {credentials.length === 0 ? (
                  <tr><td className="table-empty" colSpan={7}>尚无管理员主动保存的凭据。</td></tr>
                ) : credentials.map((credential) => (
                  <tr key={credential.id}>
                    <td><strong>{credential.label || "未命名凭据"}</strong></td>
                    <td>
                      {credential.host || credential.hostname || credential.address || "任意目标"}
                      <small>{credential.username || "—"} · SSH {credential.port || credential.ssh_port || 22}</small>
                    </td>
                    <td>{credential.auth_type === "private_key" ? "SSH 私钥" : "密码"}</td>
                    <td>
                      <span className={`status-pill ${credential.reuse_allowed ? "online" : "neutral"}`}>
                        {credential.reuse_allowed ? "可显式复用" : "仅原主机"}
                      </span>
                    </td>
                    <td>{formatTime(credential.last_used_at)}</td>
                    <td>
                      {formatTime(credential.created_at)}
                      <small>轮换：{formatTime(credential.rotated_at)}</small>
                    </td>
                    <td className="action-cell">
                      <button
                        className="secondary-button compact"
                        onClick={() => void setCredentialReuseScope(credential)}
                        type="button"
                      >
                        {credential.reuse_allowed ? "取消复用" : "允许复用"}
                      </button>
                      <button
                        className="secondary-button compact"
                        onClick={() => setRotateCredential(credential)}
                        type="button"
                      >
                        轮换
                      </button>
                      <button
                        className="ghost-button danger-text"
                        onClick={() => void removeCredential(credential)}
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
        </section>
      ) : null}

      {deployHost ? (
        <DeployDialog
          credentials={credentials}
          host={deployHost}
          onClose={() => setDeployHost(null)}
          onCreated={async (deployment) => {
            setDeployHost(null);
            setDeployments((current) => [deployment, ...current.filter((item) => item.id !== deployment.id)]);
            setNotice(`部署任务 ${deployment.id} 已创建，可在“部署任务”查看进度。`);
            await load(true);
            setTab("deployments");
          }}
          onSignedOut={onSignedOut}
        />
      ) : null}

      {rotateCredential ? (
        <RotateCredentialDialog
          credential={rotateCredential}
          onClose={() => setRotateCredential(null)}
          onRotated={async (updated) => {
            setRotateCredential(null);
            setCredentials((current) => current.map((item) => item.id === updated.id ? updated : item));
            setNotice("凭据已轮换；旧凭据已失效。");
          }}
          onSignedOut={onSignedOut}
        />
      ) : null}
    </div>
  );
}

function DeployDialog({
  credentials,
  host,
  onClose,
  onCreated,
  onSignedOut
}: {
  credentials: SavedCredential[];
  host: ScanHost;
  onClose: () => void;
  onCreated: (deployment: DeploymentRecord) => void | Promise<void>;
  onSignedOut: () => void;
}) {
  const matchingCredentials = useMemo(
    () => credentials.filter(
      (credential) => (credential.host || credential.hostname || credential.address) === hostAddress(host)
    ),
    [credentials, host]
  );
  const reusableCredentials = useMemo(
    () => credentials.filter((credential) => {
      const credentialHost = credential.host || credential.hostname || credential.address || "";
      return credentialHost !== hostAddress(host) &&
        credential.reuse_allowed === true &&
        (credential.port || credential.ssh_port || 22) === Number(host.ssh_port || 22) &&
        Boolean(credential.username);
    }),
    [credentials, host]
  );
  const preferredCredential = matchingCredentials[0];
  const [sshPort, setSshPort] = useState(String(preferredCredential?.port || preferredCredential?.ssh_port || host.ssh_port || 22));
  const [username, setUsername] = useState(preferredCredential?.username || "");
  const [credentialMode, setCredentialMode] = useState<"temporary" | "saved" | "reuse">(
    preferredCredential ? "saved" : "temporary"
  );
  const [credentialId, setCredentialId] = useState(preferredCredential?.id || "");
  const [reuseConfirmed, setReuseConfirmed] = useState(false);
  const [authType, setAuthType] = useState<"password" | "private_key">(
    preferredCredential?.auth_type === "private_key" ? "private_key" : "password"
  );
  const [sshPassword, setSshPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [sudoMode, setSudoMode] = useState<SudoMode>(
    normalizeSudoMode(preferredCredential?.sudo_mode)
  );
  const [sudoPassword, setSudoPassword] = useState("");
  const [fingerprint, setFingerprint] = useState(fingerprintOf(host));
  const [confirmHostKey, setConfirmHostKey] = useState(false);
  const [saveCredential, setSaveCredential] = useState(false);
  const [saveReusable, setSaveReusable] = useState(false);
  const [credentialLabel, setCredentialLabel] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const clearSecrets = useCallback(() => {
    setSshPassword("");
    setPrivateKey("");
    setKeyPassphrase("");
    setSudoPassword("");
  }, []);
  const dialogRef = useDialogFocus<HTMLElement>(true, () => {
    if (!submitting) {
      clearSecrets();
      onClose();
    }
  });

  const expectedFingerprint = fingerprintOf(host);
  const fingerprintMatches =
    Boolean(fingerprint.trim()) &&
    (!expectedFingerprint || fingerprint.trim() === expectedFingerprint);
  const credentialReady =
    credentialMode === "saved"
      ? Boolean(credentialId)
      : credentialMode === "reuse"
        ? Boolean(credentialId) && reuseConfirmed
      : authType === "password" ? sshPassword.length > 0 : privateKey.trim().length > 0;
  const canSubmit =
    Boolean(username.trim()) &&
    Number(sshPort) > 0 &&
    credentialReady &&
    fingerprintMatches &&
    confirmHostKey &&
    (credentialMode !== "temporary" || !saveCredential || credentialLabel.trim().length > 0);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError("");
    try {
      const saved = (credentialMode === "reuse" ? reusableCredentials : matchingCredentials)
        .find((item) => item.id === credentialId);
      const result = await api.startDeployment({
        host: hostAddress(host),
        port: Number(sshPort),
        username: username.trim(),
        ...(credentialMode !== "temporary" && saved ? {
          credential_id: saved.id,
          auth_type: saved.auth_type === "private_key" ? "private_key" : "password",
          allow_credential_reuse: credentialMode === "reuse"
        } : {
          auth_type: authType,
          ...(authType === "password" ? { password: sshPassword } : {
            private_key: privateKey,
            passphrase: keyPassphrase || undefined
          })
        }),
        sudo_mode: sudoMode,
        ...(sudoMode === "sudo_password" ? { sudo_password: sudoPassword } : {}),
        host_key_fingerprint: fingerprint.trim(),
        confirm_host_key: true,
        save_credential: credentialMode === "temporary" && saveCredential,
        save_reusable: credentialMode === "temporary" && saveCredential && saveReusable,
        label: credentialMode === "temporary" && saveCredential ? credentialLabel.trim() : undefined
      });
      const deployment = "deployment" in result && result.deployment
        ? result.deployment
        : result as DeploymentRecord;
      clearSecrets();
      await onCreated(deployment);
    } catch (cause) {
      clearSecrets();
      if (!isSignedOut(cause, onSignedOut)) {
        setError(errorMessage(cause, "创建部署任务失败"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" role="presentation">
      <section
        aria-labelledby="deploy-dialog-title"
        aria-modal="true"
        className="modal-card discovery-modal"
        ref={dialogRef}
        role="dialog"
        tabIndex={-1}
      >
        <button aria-label="关闭部署对话框" className="modal-close" onClick={() => { clearSecrets(); onClose(); }} type="button">
          <CloseIcon />
        </button>
        <div className="modal-icon"><ShieldIcon /></div>
        <h2 id="deploy-dialog-title">主动部署 Argus 客户端</h2>
        <p className="modal-description">
          目标：<strong>{hostName(host)}</strong>（{hostAddress(host)}）。凭据仅用于本次 SSH 安装，默认不保存。
        </p>

        {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

        <form className="deployment-form" onSubmit={(event) => void submit(event)}>
          {matchingCredentials.length > 0 || reusableCredentials.length > 0 ? (
            <div className="credential-source">
              {matchingCredentials.length > 0 ? (
                <p className="credential-match-note">
                  已找到 {matchingCredentials.length} 条与此主机匹配的加密凭据，默认复用所选凭据；私钥和密码不会在页面展示。
                </p>
              ) : (
                <p className="credential-match-note credential-match-note--cross">
                  当前主机没有保存凭据。可以选择其他已保存凭据，但必须明确确认后才能用于本机。
                </p>
              )}
              <label className="check-row">
                <input
                  checked={credentialMode === "temporary"}
                  name="credential-source"
                  onChange={() => {
                    setCredentialMode("temporary");
                    setCredentialId("");
                    setReuseConfirmed(false);
                  }}
                  type="radio"
                />
                <span>使用临时凭据（仅在本次安装内存中使用）</span>
              </label>
              {matchingCredentials.length > 0 ? (
                <label className="check-row">
                  <input
                    checked={credentialMode === "saved"}
                    name="credential-source"
                    onChange={() => {
                      setCredentialMode("saved");
                      setReuseConfirmed(false);
                      if (preferredCredential) {
                        setCredentialId(preferredCredential.id);
                        setSshPort(String(preferredCredential.port || preferredCredential.ssh_port || 22));
                        setUsername(preferredCredential.username || "");
                        setSudoMode(normalizeSudoMode(preferredCredential.sudo_mode));
                      }
                    }}
                    type="radio"
                  />
                  <span>使用已保存且与本机匹配的加密凭据</span>
                </label>
              ) : null}
              {credentialMode === "saved" ? (
                <label className="field">
                  <span>选择已保存凭据</span>
                  <select
                    aria-label="选择已保存凭据"
                    onChange={(event) => {
                      const id = event.target.value;
                      setCredentialId(id);
                      const credential = matchingCredentials.find((item) => item.id === id);
                      if (!credential) return;
                      setSshPort(String(credential.port || credential.ssh_port || 22));
                      setUsername(credential.username || "");
                      setSudoMode(normalizeSudoMode(credential.sudo_mode));
                    }}
                    value={credentialId}
                  >
                    <option value="">请选择…</option>
                    {matchingCredentials.map((credential) => (
                      <option key={credential.id} value={credential.id}>
                        {credential.label || "未命名凭据"} · {credential.username || "—"} · SSH {credential.port || credential.ssh_port || 22}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
              {reusableCredentials.length > 0 ? (
                <>
                  <label className="check-row">
                    <input
                      checked={credentialMode === "reuse"}
                      name="credential-source"
                      onChange={() => {
                        setCredentialMode("reuse");
                        setCredentialId("");
                        setReuseConfirmed(false);
                      }}
                      type="radio"
                    />
                    <span>显式复用其他主机的已保存凭据</span>
                  </label>
                  {credentialMode === "reuse" ? (
                    <>
                      <label className="field">
                        <span>选择其他主机的已保存凭据</span>
                        <select
                          aria-label="选择其他主机的已保存凭据"
                          onChange={(event) => {
                            const id = event.target.value;
                            setCredentialId(id);
                            setReuseConfirmed(false);
                            const credential = reusableCredentials.find((item) => item.id === id);
                            if (!credential) return;
                            setSshPort(String(credential.port || credential.ssh_port || 22));
                            setUsername(credential.username || "");
                            setSudoMode(normalizeSudoMode(credential.sudo_mode));
                          }}
                          value={credentialId}
                        >
                          <option value="">请选择…</option>
                          {reusableCredentials.map((credential) => (
                            <option key={credential.id} value={credential.id}>
                              {credential.label || "未命名凭据"} · {credential.username || "—"} · 原主机 {credential.host || credential.hostname || credential.address}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="check-row reuse-confirmation">
                        <input
                          checked={reuseConfirmed}
                          disabled={!credentialId}
                          onChange={(event) => setReuseConfirmed(event.target.checked)}
                          type="checkbox"
                        />
                        <span>
                          我确认将来源主机的同一账号和端口凭据显式用于当前主机；本次使用会写入平台审计。
                        </span>
                      </label>
                    </>
                  ) : null}
                </>
              ) : null}
            </div>
          ) : null}

          <div className="deployment-form-grid">
            <label className="field">
              <span>SSH 端口</span>
              <input
                aria-label="SSH 端口"
                disabled={credentialMode !== "temporary"}
                max="65535"
                min="1"
                onChange={(event) => setSshPort(event.target.value)}
                type="number"
                value={sshPort}
              />
            </label>
            <label className="field">
              <span>SSH 用户名</span>
              <input
                aria-label="SSH 用户名"
                autoComplete="off"
                disabled={credentialMode !== "temporary"}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="例如 linyiyao"
                value={username}
              />
            </label>
            {credentialMode === "temporary" ? (
              <>
                <label className="field">
                  <span>SSH 认证方式</span>
                  <select
                    aria-label="SSH 认证方式"
                    onChange={(event) => setAuthType(event.target.value as "password" | "private_key")}
                    value={authType}
                  >
                    <option value="password">密码</option>
                    <option value="private_key">私钥</option>
                  </select>
                </label>
                <label className="field">
                  <span>sudo 方式</span>
                  <select
                    aria-label="sudo 方式"
                    onChange={(event) => setSudoMode(event.target.value as typeof sudoMode)}
                    value={sudoMode}
                  >
                    <option value="same_password">使用同一密码</option>
                    <option value="sudo_password">使用独立 sudo 密码</option>
                    <option value="nopasswd">已配置 NOPASSWD</option>
                  </select>
                </label>
              </>
            ) : null}
          </div>

          {credentialMode === "saved" ? (
            <div className="banner banner--info">
              部署任务只向服务端传递凭据 ID；密码或私钥不会返回浏览器。
            </div>
          ) : authType === "password" ? (
            <label className="field">
              <span>SSH 密码</span>
              <input
                aria-label="SSH 密码"
                autoComplete="new-password"
                onChange={(event) => setSshPassword(event.target.value)}
                type="password"
                value={sshPassword}
              />
            </label>
          ) : (
            <>
              <label className="field">
                <span>SSH 私钥</span>
                <textarea
                  aria-label="SSH 私钥"
                  autoComplete="off"
                  onChange={(event) => setPrivateKey(event.target.value)}
                  placeholder="粘贴仅在本次部署中使用的私钥"
                  rows={5}
                  spellCheck={false}
                  value={privateKey}
                />
              </label>
              <label className="field">
                <span>私钥口令（可选）</span>
                <input
                  aria-label="私钥口令"
                  autoComplete="new-password"
                  onChange={(event) => setKeyPassphrase(event.target.value)}
                  type="password"
                  value={keyPassphrase}
                />
              </label>
            </>
          )}

          {credentialMode === "temporary" && sudoMode === "sudo_password" ? (
            <label className="field">
              <span>sudo 密码</span>
              <input
                aria-label="sudo 密码"
                autoComplete="new-password"
                onChange={(event) => setSudoPassword(event.target.value)}
                type="password"
                value={sudoPassword}
              />
            </label>
          ) : null}

          <div className="hostkey-box">
            <div className="hostkey-heading">
              <span className="modal-icon modal-icon--small"><KeyIcon /></span>
              <div>
                <strong>确认 SSH 主机密钥</strong>
                <p>平台会在提交凭据前核对该指纹；不匹配将立即终止。</p>
              </div>
            </div>
            <label className="field">
              <span>扫描获取的主机密钥指纹</span>
              <input
                aria-label="主机密钥指纹"
                onChange={(event) => setFingerprint(event.target.value)}
                spellCheck={false}
                value={fingerprint}
              />
            </label>
            {expectedFingerprint && fingerprint.trim() !== expectedFingerprint ? (
              <p className="field-error">输入与扫描结果不一致，无法继续。</p>
            ) : null}
            <label className="check-row">
              <input
                checked={confirmHostKey}
                onChange={(event) => setConfirmHostKey(event.target.checked)}
                type="checkbox"
              />
              <span>我已核对并确认这是目标服务器的 SSH 主机密钥指纹。</span>
            </label>
          </div>

          {credentialMode === "temporary" ? <div className="credential-optin">
            <label className="check-row">
              <input
                checked={saveCredential}
                onChange={(event) => setSaveCredential(event.target.checked)}
                type="checkbox"
              />
              <span>由平台加密保存本次凭据，供后续部署复用</span>
            </label>
            <p>
              默认只在内存中使用。勾选后，凭据以信封加密保存；界面永不显示或导出，使用、轮换和删除都会写入审计。
            </p>
            {saveCredential ? (
              <>
                <label className="field">
                  <span>凭据标签</span>
                  <input
                    aria-label="凭据标签"
                    onChange={(event) => setCredentialLabel(event.target.value)}
                    placeholder="例如：机房 Rocky 批量部署管理员"
                    value={credentialLabel}
                  />
                </label>
                <label className="check-row">
                  <input
                    checked={saveReusable}
                    onChange={(event) => setSaveReusable(event.target.checked)}
                    type="checkbox"
                  />
                  <span>允许以后在逐次确认和审计后显式复用到其他已登记主机</span>
                </label>
              </>
            ) : null}
          </div> : null}

          <div className="deployment-token-state">
            <span className="status-dot status-dot--ok" />
            服务端会在任务开始时自动创建一次性注册令牌，并仅向目标客户端下发。
          </div>

          <div className="modal-actions">
            <button
              className="secondary-button"
              disabled={submitting}
              onClick={() => {
                clearSecrets();
                onClose();
              }}
              type="button"
            >
              取消
            </button>
            <button className="primary-button" disabled={!canSubmit || submitting} type="submit">
              {submitting ? "正在提交安全部署任务…" : "确认并创建部署任务"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

function RotateCredentialDialog({
  credential,
  onClose,
  onRotated,
  onSignedOut
}: {
  credential: SavedCredential;
  onClose: () => void;
  onRotated: (credential: SavedCredential) => void | Promise<void>;
  onSignedOut: () => void;
}) {
  const [authType, setAuthType] = useState<"password" | "private_key">(
    credential.auth_type === "private_key" ? "private_key" : "password"
  );
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [sudoMode, setSudoMode] = useState<SudoMode>(normalizeSudoMode(credential.sudo_mode));
  const [sudoPassword, setSudoPassword] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const dialogRef = useDialogFocus<HTMLElement>(true, onClose);

  const clear = () => {
    setPassword("");
    setPrivateKey("");
    setPassphrase("");
    setSudoPassword("");
  };

  useEffect(() => () => clear(), []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      const updated = await api.rotateCredential(credential.id, {
        auth_type: authType,
        ...(authType === "password" ? { password } : {
          private_key: privateKey,
          passphrase: passphrase || undefined
        }),
        sudo_mode: sudoMode,
        ...(sudoMode === "sudo_password" ? { sudo_password: sudoPassword } : {}),
        reason: reason.trim()
      });
      clear();
      await onRotated(updated);
    } catch (cause) {
      clear();
      if (!isSignedOut(cause, onSignedOut)) {
        setError(errorMessage(cause, "轮换凭据失败"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  const ready = authType === "password" ? password.length > 0 : privateKey.trim().length > 0;

  return (
    <div className="modal-backdrop" role="presentation">
      <section aria-labelledby="rotate-dialog-title" aria-modal="true" className="modal-card discovery-modal" ref={dialogRef} role="dialog" tabIndex={-1}>
        <button aria-label="关闭轮换对话框" className="modal-close" onClick={() => { clear(); onClose(); }} type="button">
          <CloseIcon />
        </button>
        <div className="modal-icon"><KeyIcon /></div>
        <h2 id="rotate-dialog-title">轮换部署凭据</h2>
        <p className="modal-description">
          {credential.label || credential.username || credential.id}。提交新凭据后旧凭据立即失效。
        </p>
        {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
        <form className="deployment-form" onSubmit={(event) => void submit(event)}>
          <label className="field">
            <span>新认证方式</span>
            <select aria-label="新认证方式" onChange={(event) => setAuthType(event.target.value as typeof authType)} value={authType}>
              <option value="password">密码</option>
              <option value="private_key">私钥</option>
            </select>
          </label>
          {authType === "password" ? (
            <label className="field">
              <span>新 SSH 密码</span>
              <input aria-label="新 SSH 密码" autoComplete="new-password" onChange={(event) => setPassword(event.target.value)} type="password" value={password} />
            </label>
          ) : (
            <>
              <label className="field">
                <span>新 SSH 私钥</span>
                <textarea aria-label="新 SSH 私钥" autoComplete="off" onChange={(event) => setPrivateKey(event.target.value)} rows={5} value={privateKey} />
              </label>
              <label className="field">
                <span>新私钥口令（可选）</span>
                <input aria-label="新私钥口令" autoComplete="new-password" onChange={(event) => setPassphrase(event.target.value)} type="password" value={passphrase} />
              </label>
            </>
          )}
          <label className="field">
            <span>sudo 方式</span>
            <select aria-label="轮换 sudo 方式" onChange={(event) => setSudoMode(event.target.value as typeof sudoMode)} value={sudoMode}>
              <option value="same_password">使用同一密码</option>
              <option value="sudo_password">使用独立 sudo 密码</option>
              <option value="nopasswd">已配置 NOPASSWD</option>
            </select>
          </label>
          {sudoMode === "sudo_password" ? (
            <label className="field">
              <span>新 sudo 密码</span>
              <input aria-label="新 sudo 密码" autoComplete="new-password" onChange={(event) => setSudoPassword(event.target.value)} type="password" value={sudoPassword} />
            </label>
          ) : null}
          <label className="field">
            <span>轮换原因</span>
            <input aria-label="轮换原因" onChange={(event) => setReason(event.target.value)} placeholder="必填，将写入审计日志" value={reason} />
          </label>
          <div className="modal-actions">
            <button className="secondary-button" disabled={submitting} onClick={() => { clear(); onClose(); }} type="button">取消</button>
            <button className="primary-button" disabled={submitting || !ready || !reason.trim()} type="submit">
              {submitting ? "正在轮换…" : "确认轮换"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
