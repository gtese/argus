import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "./api";
import { CloseIcon, KeyIcon, RefreshIcon, ServerIcon } from "./icons";
import type {
  EnrollmentToken,
  GatewayCoverage,
  GatewayCorrelationState,
  GatewaySummaryQuery,
  GatewaySummaryRecord
} from "./types";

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
    hour12: false
  }).format(date);
}

function responseSize(value?: number) {
  if (value === undefined || value === null || !Number.isFinite(value)) return "—";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
}

function correlationLabel(state: GatewayCorrelationState | string) {
  if (state === "matched") return "已匹配";
  if (state === "ambiguous") return "多个匹配";
  return "未匹配";
}

function contentLabel(visibility: string) {
  if (visibility === "unknown") return "未知 · 加密隧道";
  if (visibility === "scanned") return "已检查";
  return "未知";
}

function GatewayCoverageCards({ coverage }: { coverage: GatewayCoverage }) {
  const online = coverage.gateways.filter((gateway) => gateway.online).length;
  const totals = coverage.totals;
  const gaps = totals.unmatched + totals.ambiguous;
  return (
    <section className="egress-metrics" aria-label="网关覆盖指标">
      <article className="egress-metric">
        <span>采集网关</span>
        <strong>{online} / {coverage.gateways.length}</strong>
        <small>在线 / 已注册</small>
      </article>
      <article className="egress-metric">
        <span>最近 {coverage.window_hours} 小时摘要</span>
        <strong>{totals.summaries}</strong>
        <small>放行 {totals.allowed} · 拒绝 {totals.blocked}</small>
      </article>
      <article className="egress-metric">
        <span>已关联受管服务器</span>
        <strong>{totals.matched}</strong>
        <small>按来源 IP 唯一匹配</small>
      </article>
      <article className={`egress-metric ${gaps > 0 ? "egress-metric--attention" : ""}`}>
        <span>归属缺口</span>
        <strong>{gaps}</strong>
        <small>未匹配 {totals.unmatched} · 多个匹配 {totals.ambiguous}</small>
      </article>
    </section>
  );
}

export function EgressPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [coverage, setCoverage] = useState<GatewayCoverage | null>(null);
  const [summaries, setSummaries] = useState<GatewaySummaryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [action, setAction] = useState("");
  const [correlation, setCorrelation] = useState("");
  const [domain, setDomain] = useState("");
  const [applied, setApplied] = useState<GatewaySummaryQuery>({ limit: 100 });
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [creatingToken, setCreatingToken] = useState(false);
  const [copied, setCopied] = useState<"token" | "command" | "">("");

  const load = useCallback(async (background = false) => {
    if (background) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const [nextCoverage, nextSummaries] = await Promise.all([
        api.gatewayCoverage(),
        api.gatewaySummaries(applied)
      ]);
      setCoverage(nextCoverage);
      setSummaries(Array.isArray(nextSummaries.summaries) ? nextSummaries.summaries : []);
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSignedOut();
        return;
      }
      setError(reason instanceof Error ? reason.message : "无法加载网关外发覆盖");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [applied, onSignedOut]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 60_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const command = useMemo(() => {
    const hint = token?.install_hint || "argus-gateway-relay enroll --server https://sec.tri.local --state-dir /var/lib/argus-gateway-relay --token-file /root/gateway.token";
    return hint;
  }, [token]);

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    const next: GatewaySummaryQuery = { limit: 100 };
    if (action === "allowed" || action === "blocked") next.action = action;
    if (correlation === "matched" || correlation === "unmatched" || correlation === "ambiguous") {
      next.correlation_state = correlation;
    }
    if (domain.trim()) next.domain = domain.trim().toLowerCase();
    setApplied(next);
  }

  function resetFilters() {
    setAction("");
    setCorrelation("");
    setDomain("");
    setApplied({ limit: 100 });
  }

  async function createGatewayToken() {
    setCreatingToken(true);
    setError("");
    setCopied("");
    try {
      const result = await api.createGatewayEnrollmentToken();
      if (result.role !== "gateway") {
        setError("平台没有返回网关角色令牌，请联系管理员检查服务端版本。");
        return;
      }
      setToken(result);
    } catch (reason) {
      if (!(reason instanceof ApiError && reason.status === 401)) {
        setError(reason instanceof Error ? reason.message : "创建网关接入令牌失败");
      } else {
        onSignedOut();
      }
    } finally {
      setCreatingToken(false);
    }
  }

  async function copyText(kind: "token" | "command", value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(kind);
    } catch {
      setCopied("");
    }
  }

  return (
    <div className="operations-page egress-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">EGRESS OBSERVABILITY</p>
          <h1>网关外发覆盖</h1>
          <p className="page-subtitle">
            汇总受控出口看到的连接去向、放行结果与服务器归属。网关只提供元数据，内容仍由端点证据说明。
          </p>
        </div>
        <div className="hero-actions">
          <button className="secondary-button" disabled={creatingToken} onClick={() => void createGatewayToken()} type="button">
            <KeyIcon />
            {creatingToken ? "正在创建…" : "创建网关令牌"}
          </button>
          <button aria-label="刷新网关覆盖" className="secondary-button" disabled={refreshing} onClick={() => void load(true)} type="button">
            <RefreshIcon className={refreshing ? "spin" : ""} />
            刷新
          </button>
        </div>
      </section>

      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}

      {token ? (
        <section className="egress-token-panel" aria-label="一次性网关接入令牌">
          <div className="egress-token-heading">
            <div>
              <span className="panel-kicker">ONE-TIME GATEWAY ENROLLMENT</span>
              <h2>网关接入令牌已创建</h2>
            </div>
            <button aria-label="关闭网关令牌" className="icon-button" onClick={() => { setToken(null); setCopied(""); }} type="button">
              <CloseIcon />
            </button>
          </div>
          <p>令牌只显示这一次。将它写入仅 root 可读的文件，不要在命令参数或聊天记录中长期保存。</p>
          <div className="egress-token-value">
            <code>{token.token}</code>
            <button className="secondary-button" onClick={() => void copyText("token", token.token)} type="button">
              {copied === "token" ? "已复制" : "复制令牌"}
            </button>
          </div>
          <div className="egress-token-command">
            <pre>{command}</pre>
            <button className="secondary-button" onClick={() => void copyText("command", command)} type="button">
              {copied === "command" ? "已复制" : "复制命令"}
            </button>
          </div>
          <small>到期时间：{displayTime(token.expires_at)}。令牌只能用于网关角色，普通服务器令牌不能提交网关摘要。</small>
        </section>
      ) : null}

      {coverage ? <GatewayCoverageCards coverage={coverage} /> : null}

      <section className="panel egress-gateways-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">REGISTERED GATEWAYS</span>
            <h2>采集网关</h2>
          </div>
        </div>
        {loading && !coverage ? (
          <div className="empty-state">正在加载网关状态…</div>
        ) : coverage && coverage.gateways.length === 0 ? (
          <div className="empty-state">
            <ServerIcon />
            <p>还没有网关身份。创建网关令牌并在 253 上完成独立采集器注册后，这里会显示状态与覆盖。</p>
          </div>
        ) : coverage ? (
          <div className="egress-gateway-grid">
            {coverage.gateways.map((gateway) => (
              <article key={gateway.id || gateway.device_id || gateway.hostname} className="egress-gateway-card">
                <div className="egress-gateway-topline">
                  <div>
                    <strong>{gateway.hostname || "未命名网关"}</strong>
                    <code>{gateway.ip || "—"}</code>
                  </div>
                  <span className={`egress-state ${gateway.online ? "egress-state--online" : "egress-state--offline"}`}>
                    {gateway.online ? "在线" : "离线"}
                  </span>
                </div>
                <dl>
                  <div><dt>最近心跳</dt><dd>{displayTime(gateway.last_seen_at || gateway.last_seen)}</dd></div>
                  <div><dt>最近摘要</dt><dd>{displayTime(gateway.last_summary_at)}</dd></div>
                  <div><dt>24h 摘要</dt><dd>{gateway.counts?.summaries ?? 0}</dd></div>
                  <div><dt>归属缺口</dt><dd>{(gateway.counts?.unmatched ?? 0) + (gateway.counts?.ambiguous ?? 0)}</dd></div>
                </dl>
              </article>
            ))}
          </div>
        ) : null}
      </section>

      <section className="panel egress-summary-panel">
        <div className="panel-heading egress-summary-heading">
          <div>
            <span className="panel-kicker">GATEWAY SESSION METADATA</span>
            <h2>最近外发摘要</h2>
          </div>
          <span className="egress-count">{summaries.length} 条</span>
        </div>
        <form className="egress-filters" onSubmit={applyFilters}>
          <label className="field">
            <span>放行结果</span>
            <select aria-label="动作筛选" value={action} onChange={(event) => setAction(event.target.value)}>
              <option value="">全部</option>
              <option value="allowed">放行</option>
              <option value="blocked">拒绝</option>
            </select>
          </label>
          <label className="field">
            <span>服务器归属</span>
            <select aria-label="来源关联筛选" value={correlation} onChange={(event) => setCorrelation(event.target.value)}>
              <option value="">全部</option>
              <option value="matched">已匹配</option>
              <option value="unmatched">未匹配</option>
              <option value="ambiguous">多个匹配</option>
            </select>
          </label>
          <label className="field">
            <span>目标域名</span>
            <input aria-label="目标域名筛选" placeholder="例如 chatgpt.com" value={domain} onChange={(event) => setDomain(event.target.value)} />
          </label>
          <div className="egress-filter-actions">
            <button className="secondary-button" onClick={resetFilters} type="button">重置</button>
            <button className="primary-button" type="submit">应用筛选</button>
          </div>
        </form>

        {loading && summaries.length === 0 ? (
          <div className="empty-state">正在加载外发摘要…</div>
        ) : summaries.length === 0 ? (
          <div className="empty-state">没有符合当前筛选条件的网关摘要。</div>
        ) : (
          <div className="table-scroll">
            <table className="data-table egress-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>来源服务器</th>
                  <th>来源 IP</th>
                  <th>目标</th>
                  <th>结果</th>
                  <th>网关</th>
                  <th>内容可见性</th>
                  <th>响应字节</th>
                </tr>
              </thead>
              <tbody>
                {summaries.map((summary) => (
                  <tr key={summary.summary_id}>
                    <td><time dateTime={summary.collected_at}>{displayTime(summary.collected_at)}</time></td>
                    <td>
                      <strong>
                        {summary.correlation_state === "matched"
                          ? summary.source_hostname || summary.source_device_id || "已匹配服务器"
                          : summary.correlation_state === "ambiguous"
                            ? "多个受管服务器匹配"
                            : "未匹配到受管服务器"}
                      </strong>
                      <span className={`egress-correlation egress-correlation--${summary.correlation_state}`}>
                        {correlationLabel(summary.correlation_state)}
                      </span>
                    </td>
                    <td><code>{summary.source_ip}</code></td>
                    <td>
                      <strong>{summary.destination_domain || summary.destination_ip || "未知"}</strong>
                      <span>{summary.protocol} / {summary.destination_port}{summary.destination_ip && summary.destination_domain ? ` · ${summary.destination_ip}` : ""}</span>
                    </td>
                    <td>
                      <span className={`egress-action egress-action--${summary.action}`}>
                        {summary.action === "allowed" ? "放行" : summary.action === "blocked" ? "拒绝" : "未知"}
                      </span>
                    </td>
                    <td>{summary.gateway_hostname || "网关"}</td>
                    <td>
                      <span className={`egress-content egress-content--${summary.content_visibility}`}>
                        {contentLabel(summary.content_visibility)}
                      </span>
                    </td>
                    <td title="Squid 响应字节，不代表客户端上传量">{responseSize(summary.response_bytes)}</td>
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
