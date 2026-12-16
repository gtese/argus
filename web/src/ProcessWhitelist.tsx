import { FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, api } from "./api";
import { RefreshIcon } from "./icons";
import type { ProcessWhitelistEntry } from "./types";

function listFrom(
  payload:
    | ProcessWhitelistEntry[]
    | {
        entries?: ProcessWhitelistEntry[];
        rules?: ProcessWhitelistEntry[];
        items?: ProcessWhitelistEntry[];
      }
): ProcessWhitelistEntry[] {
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

function validateExecutable(value: string): string {
  const executable = value.trim();
  if (!executable) return "请输入完整的绝对路径。";
  if (!executable.startsWith("/") || executable === "/") return "必须填写以 / 开头的完整绝对路径。";
  if (/[*?\[\]\x00-\x1f]/.test(executable)) return "不支持通配符或控制字符，只允许精确路径。";
  if (executable.split("/").some((part) => part === "." || part === "..")) return "路径不能包含 . 或 ..。";
  return "";
}

export function ProcessWhitelistPage({ onSignedOut }: { onSignedOut: () => void }) {
  const [entries, setEntries] = useState<ProcessWhitelistEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [executable, setExecutable] = useState("");
  const [label, setLabel] = useState("");
  const [reason, setReason] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setEntries(listFrom(await api.processWhitelist()));
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "无法加载进程白名单"));
    } finally {
      setLoading(false);
    }
  }, [onSignedOut]);

  useEffect(() => {
    void load();
  }, [load]);

  async function addEntry(event: FormEvent) {
    event.preventDefault();
    const pathError = validateExecutable(executable);
    if (pathError) {
      setError(pathError);
      return;
    }
    if (!reason.trim()) {
      setError("请填写加入白名单的原因。");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await api.createProcessWhitelistEntry({
        executable: executable.trim(),
        label: label.trim(),
        reason: reason.trim()
      });
      setExecutable("");
      setLabel("");
      setReason("");
      await load();
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "添加进程白名单失败"));
    } finally {
      setSubmitting(false);
    }
  }

  async function removeEntry(entry: ProcessWhitelistEntry) {
    if (!window.confirm(`确认移除进程“${entry.executable}”的外联告警豁免？原始网络事件仍会保留。`)) return;
    const deleteReason = window.prompt("请输入删除原因（必填，将写入审计日志）：")?.trim();
    if (!deleteReason) {
      setError("删除白名单必须填写原因。");
      return;
    }
    setError("");
    try {
      await api.deleteProcessWhitelistEntry(entry.id, deleteReason);
      setEntries((current) => current.filter((item) => item.id !== entry.id));
    } catch (cause) {
      if (authExpired(cause)) onSignedOut();
      else setError(errorText(cause, "删除进程白名单失败"));
    }
  }

  return (
    <div className="operations-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">PROCESS ALERT POLICY</p>
          <h1>进程白名单</h1>
          <p className="page-subtitle">
            为可信系统程序配置外联告警豁免。白名单只抑制匹配进程的外部目的地告警，不删除原始事件，也不影响内容命中、远程会话回传和凭据告警。
          </p>
        </div>
        <button
          aria-label="刷新进程白名单"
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

      <section className="panel process-policy-note" aria-label="白名单作用范围">
        <div>
          <span className="panel-kicker">SCOPE &amp; SAFETY</span>
          <h2>只豁免低风险外联告警</h2>
        </div>
        <ul>
          <li>仅匹配完整的规范绝对路径，例如 <code>/usr/sbin/chronyd</code>；不支持程序名、通配符或模糊匹配。</li>
          <li>匹配进程产生的网络事件仍被保存和检索，仅不再生成“外部目的地访问”告警。</li>
          <li>内容检测、远程会话回传、sudo/凭据等高优先级告警不会被白名单抑制。</li>
        </ul>
      </section>

      <section className="panel operations-form-panel">
        <div className="panel-heading">
          <div>
            <span className="panel-kicker">ADD TRUSTED PROCESS</span>
            <h2>新增系统进程豁免</h2>
          </div>
        </div>
        <form className="operations-form process-whitelist-form" onSubmit={(event) => void addEntry(event)}>
          <label className="field">
            <span>可执行文件绝对路径</span>
            <input
              aria-label="可执行文件绝对路径"
              onChange={(event) => setExecutable(event.target.value)}
              placeholder="例如 /usr/sbin/chronyd"
              required
              value={executable}
            />
          </label>
          <label className="field">
            <span>程序说明（可选）</span>
            <input
              aria-label="程序说明"
              onChange={(event) => setLabel(event.target.value)}
              placeholder="例如 时间同步服务"
              value={label}
            />
          </label>
          <label className="field operations-reason">
            <span>加入原因</span>
            <input
              aria-label="加入原因"
              onChange={(event) => setReason(event.target.value)}
              placeholder="填写系统服务用途或变更依据"
              required
              value={reason}
            />
          </label>
          <button className="primary-button primary-button--compact" disabled={submitting} type="submit">
            {submitting ? "正在保存..." : "添加进程白名单"}
          </button>
        </form>
      </section>

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">TRUSTED PROCESSES</span>
            <h2>当前进程白名单</h2>
          </div>
          <span className="count-badge">{entries.length} 条</span>
        </div>
        {loading ? (
          <div className="operations-loading">正在加载进程白名单...</div>
        ) : entries.length === 0 ? (
          <div className="table-empty">尚未配置系统进程白名单。</div>
        ) : (
          <div className="operations-table-wrap">
            <table className="event-table operations-table">
              <thead>
                <tr>
                  <th>可执行文件</th>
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
                    <td><code className="policy-value">{entry.executable}</code></td>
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
                        aria-label={`删除 ${entry.executable}`}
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
