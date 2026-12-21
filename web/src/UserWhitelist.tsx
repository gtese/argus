import { FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, api } from "./api";
import { RefreshIcon } from "./icons";
import type { UserWhitelistEntry } from "./types";

function listFrom(
  payload:
    | UserWhitelistEntry[]
    | {
        entries?: UserWhitelistEntry[];
        rules?: UserWhitelistEntry[];
        items?: UserWhitelistEntry[];
      }
): UserWhitelistEntry[] {
  if (Array.isArray(payload)) return payload;
  return payload.entries || payload.rules || payload.items || [];
}

function authExpired(reason: unknown): boolean {
  return reason instanceof ApiError && reason.status === 401;
}

function errorText(reason: unknown, fallback: string): string {
  return reason instanceof Error ? reason.message : fallback;
}

function displayTime(value?: string): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  }).format(parsed);
}

function validateUsername(value: string): string {
  const username = value.trim();
  if (!username) return "请输入账号名称。";
  if (!/^[A-Za-z0-9][A-Za-z0-9._@$-]{0,127}$/.test(username)) {
    return "账号必须以字母或数字开头，只允许字母、数字和 . _ - @ $。";
  }
  return "";
}

export function UserWhitelistPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [entries, setEntries] = useState<UserWhitelistEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [username, setUsername] = useState("");
  const [label, setLabel] = useState("");
  const [reason, setReason] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setEntries(listFrom(await api.userWhitelist()));
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "无法加载用户白名单"));
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  async function addEntry(event: FormEvent) {
    event.preventDefault();
    const usernameError = validateUsername(username);
    if (usernameError) {
      setError(usernameError);
      return;
    }
    if (!reason.trim()) {
      setError("请填写加入白名单的原因。");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await api.createUserWhitelistEntry({
        username: username.trim(),
        label: label.trim(),
        reason: reason.trim()
      });
      setUsername("");
      setLabel("");
      setReason("");
      await load();
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "添加用户白名单失败"));
    } finally {
      setSubmitting(false);
    }
  }

  async function removeEntry(entry: UserWhitelistEntry) {
    if (!window.confirm(`确认移除账号“${entry.username}”的外联告警豁免？原始事件仍会保留。`)) return;
    const deleteReason = window.prompt("请输入删除原因（必填，将写入审计日志）：")?.trim();
    if (!deleteReason) {
      setError("删除白名单必须填写原因。");
      return;
    }
    setError("");
    try {
      await api.deleteUserWhitelistEntry(entry.id, deleteReason);
      setEntries((current) => current.filter((item) => item.id !== entry.id));
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "删除用户白名单失败"));
    }
  }

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">USER ALERT POLICY</p>
          <h1>用户白名单</h1>
          <p className="page-subtitle">
            为可信服务账号配置普通外联告警豁免。白名单不删除原始事件，也不影响敏感内容命中、远程会话回传、浏览器访问和凭据告警。
          </p>
        </div>
        <button
          aria-label="刷新用户白名单"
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

      <section className="panel process-policy-note" aria-label="用户白名单作用范围">
        <div>
          <span className="panel-kicker">SCOPE &amp; SAFETY</span>
          <h2>只豁免低风险外联告警</h2>
        </div>
        <ul>
          <li>按完整账号名精确匹配，不区分大小写；不支持通配符或模糊匹配。</li>
          <li>匹配账号产生的原始网络事件仍被保存和检索，仅不再生成“外部目的地访问”告警。</li>
          <li>敏感内容命中、远程会话回传、浏览器访问、sudo 与凭据告警不会被抑制。</li>
        </ul>
      </section>

      <section className="panel operations-form-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">ADD TRUSTED ACCOUNT</span>
            <h2>新增用户豁免</h2>
          </div>
        </div>
        <form className="operations-form process-whitelist-form" onSubmit={(event) => void addEntry(event)}>
          <label className="field">
            <span>账号名称</span>
            <input
              aria-label="账号名称"
              onChange={(event) => setUsername(event.target.value)}
              placeholder="例如 tri-model-gw"
              required
              value={username}
            />
          </label>
          <label className="field">
            <span>账号说明（可选）</span>
            <input
              aria-label="账号说明"
              onChange={(event) => setLabel(event.target.value)}
              placeholder="例如 AI 模型网关服务账号"
              value={label}
            />
          </label>
          <label className="field operations-reason">
            <span>加入原因</span>
            <input
              aria-label="加入原因"
              onChange={(event) => setReason(event.target.value)}
              placeholder="填写服务用途或变更依据"
              required
              value={reason}
            />
          </label>
          <button className="primary-button primary-button--compact" disabled={submitting} type="submit">
            {submitting ? "正在保存..." : "添加用户白名单"}
          </button>
        </form>
      </section>

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">TRUSTED USERS</span>
            <h2>当前用户白名单</h2>
          </div>
          <span className="count-badge">{entries.length} 条</span>
        </div>
        {loading ? (
          <div className="operations-loading">正在加载用户白名单...</div>
        ) : entries.length === 0 ? (
          <div className="table-empty">尚未配置用户白名单。</div>
        ) : (
          <div className="operations-table-wrap">
            <table className="event-table operations-table">
              <thead>
                <tr>
                  <th>账号</th>
                  <th>说明</th>
                  <th>状态</th>
                  <th>加入原因</th>
                  <th>创建人</th>
                  <th>创建时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td><code className="policy-value">{entry.username}</code></td>
                    <td>{entry.label || "—"}</td>
                    <td>
                      <span className={`policy-type ${entry.enabled === false ? "policy-disabled" : ""}`}>
                        {entry.enabled === false ? "已停用" : "已启用"}
                      </span>
                    </td>
                    <td>{entry.reason || "—"}</td>
                    <td>{entry.created_by || "admin"}</td>
                    <td><time dateTime={entry.created_at}>{displayTime(entry.created_at)}</time></td>
                    <td>
                      <button
                        aria-label={`删除 ${entry.username}`}
                        className="danger-button"
                        onClick={() => void removeEntry(entry)}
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
