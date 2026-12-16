import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api } from "./api";
import { RefreshIcon } from "./icons";
import { deviceId } from "./normalize";
import type {
  AccountDirectoryEntry,
  AccountDirectoryQuery,
  AccountDirectoryResponse,
  AccountSource,
  Device
} from "./types";

const sourceLabels: Record<AccountSource, string> = {
  local: "Local",
  ad: "AD",
  nss: "NSS",
  unknown: "Unknown"
};

const sourceNotes: Record<AccountSource, string> = {
  local: "本机 /etc/passwd 账号",
  ad: "AD / LDAP 目录账号",
  nss: "其他 NSS 名称服务账号",
  unknown: "仅采集到 UID，尚未解析用户名"
};

function listFrom(
  payload: AccountDirectoryEntry[] | AccountDirectoryResponse
): AccountDirectoryEntry[] {
  if (Array.isArray(payload)) return payload;
  return payload.accounts || payload.items || [];
}

function sourceOf(value: string): AccountSource {
  return value === "local" || value === "ad" || value === "nss"
    ? value
    : "unknown";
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

function authExpired(reason: unknown): boolean {
  return reason instanceof ApiError && reason.status === 401;
}

function errorText(reason: unknown): string {
  return reason instanceof Error ? reason.message : "无法加载账号目录";
}

export function AccountDirectoryPage({
  devices,
  onSignedOut
}: {
  devices: Device[];
  onSignedOut: () => void;
}) {
  const [entries, setEntries] = useState<AccountDirectoryEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [source, setSource] = useState<AccountSource | "all">("all");
  const [device, setDevice] = useState("");
  const [searchDraft, setSearchDraft] = useState("");
  const [search, setSearch] = useState("");
  const [refreshNonce, setRefreshNonce] = useState(0);
  const requestSequence = useRef(0);

  const deviceNames = useMemo(
    () =>
      new Map(
        devices
          .map((item) => [deviceId(item), item.hostname] as const)
          .filter(([id, hostname]) => Boolean(id && hostname))
      ),
    [devices]
  );

  const query = useMemo<AccountDirectoryQuery>(
    () => ({
      source,
      device_id: device || undefined,
      q: search || undefined
    }),
    [device, search, source]
  );

  const load = useCallback(
    async (filters: AccountDirectoryQuery) => {
      const sequence = ++requestSequence.current;
      setLoading(true);
      setError("");
      try {
        const next = listFrom(await api.accounts(filters));
        if (sequence !== requestSequence.current) return;
        setEntries(
          next.map((entry) => ({
            ...entry,
            account_source: sourceOf(entry.account_source)
          }))
        );
      } catch (reason) {
        if (sequence !== requestSequence.current) return;
        if (authExpired(reason)) {
          onSignedOut();
        } else {
          setEntries([]);
          setError(errorText(reason));
        }
      } finally {
        if (sequence === requestSequence.current) setLoading(false);
      }
    },
    [onSignedOut]
  );

  useEffect(() => {
    void load(query);
  }, [load, query, refreshNonce]);

  useEffect(
    () => () => {
      requestSequence.current += 1;
    },
    []
  );

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    setSearch(searchDraft.trim());
  }

  function resetFilters() {
    setSource("all");
    setDevice("");
    setSearchDraft("");
    setSearch("");
  }

  const hasFilters = source !== "all" || Boolean(device) || Boolean(search);

  return (
    <div className="operations-page directory-page">
      <section className="hero-row">
        <div>
          <p className="eyebrow eyebrow--dark">ACCOUNT DIRECTORY</p>
          <h1>账号目录</h1>
          <p className="page-subtitle">
            按服务器汇总签名事件中解析出的登录账号，区分本地用户与企业 AD/LDAP 目录用户，便于核对 UID 身份和账号出现时间。
          </p>
        </div>
        <button
          aria-label="刷新账号目录"
          className="secondary-button"
          disabled={loading}
          onClick={() => setRefreshNonce((current) => current + 1)}
          type="button"
        >
          <RefreshIcon className={loading ? "spin" : ""} />
          刷新
        </button>
      </section>

      {error ? (
        <div className="banner banner--error" role="alert">
          {error}
        </div>
      ) : null}

      <section className="panel security-filter-panel" aria-label="账号目录筛选">
        <div className="security-filter-row directory-filter-row">
          <label className="security-filter-field">
            <span>来源</span>
            <select
              aria-label="来源"
              onChange={(event) =>
                setSource(event.target.value as AccountSource | "all")
              }
              value={source}
            >
              <option value="all">全部来源</option>
              {(Object.keys(sourceLabels) as AccountSource[]).map((value) => (
                <option key={value} value={value}>
                  {sourceLabels[value]}
                </option>
              ))}
            </select>
          </label>

          <label className="security-filter-field directory-device-filter">
            <span>服务器</span>
            <select
              aria-label="服务器"
              onChange={(event) => setDevice(event.target.value)}
              value={device}
            >
              <option value="">全部服务器</option>
              {devices.map((item) => {
                const id = deviceId(item);
                return (
                  <option key={id} value={id}>
                    {item.hostname}
                    {item.ip ? ` · ${item.ip}` : ""}
                  </option>
                );
              })}
            </select>
          </label>

          <form
            className="security-search directory-search"
            onSubmit={submitSearch}
            role="search"
          >
            <label>
              <span className="sr-only">搜索用户名或 UID</span>
              <input
                aria-label="搜索用户名或 UID"
                onChange={(event) => setSearchDraft(event.target.value)}
                placeholder="搜索用户名或 UID，例如 linyiyao / 1423602104"
                type="search"
                value={searchDraft}
              />
            </label>
            <button className="secondary-button compact" type="submit">
              搜索
            </button>
          </form>

          <button
            className="filter-tab"
            disabled={!hasFilters && !searchDraft}
            onClick={resetFilters}
            type="button"
          >
            重置
          </button>
        </div>
      </section>

      <section className="panel operations-table-panel">
        <div className="panel-heading panel-heading--wrap">
          <div>
            <span className="panel-kicker">IDENTITY INVENTORY</span>
            <h2>已发现账号</h2>
          </div>
          <div className="directory-heading-meta">
            {hasFilters ? <span className="muted-count">已应用筛选</span> : null}
            <span className="count-badge">{entries.length} 个账号</span>
          </div>
        </div>

        {loading ? (
          <div className="operations-loading" role="status">
            正在加载账号目录...
          </div>
        ) : entries.length === 0 ? (
          <div className="table-empty">
            {hasFilters
              ? "没有符合当前筛选条件的账号。"
              : "尚未发现账号。客户端上报签名登录或行为事件后，账号会按设备和来源归档在这里。"}
          </div>
        ) : (
          <div className="operations-table-wrap">
            <table
              aria-label="账号目录"
              className="event-table operations-table directory-table"
            >
              <thead>
                <tr>
                  <th>服务器</th>
                  <th>UID</th>
                  <th>用户名</th>
                  <th>来源</th>
                  <th>首次发现</th>
                  <th>最近发现</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => {
                  const accountSource = sourceOf(entry.account_source);
                  const hostname =
                    entry.hostname ||
                    deviceNames.get(entry.device_id) ||
                    entry.device_id ||
                    "未知设备";
                  return (
                    <tr key={`${entry.device_id}:${entry.uid}`}>
                      <td>
                        <strong>{hostname}</strong>
                        {entry.hostname && entry.hostname !== entry.device_id ? (
                          <small>{entry.device_id}</small>
                        ) : null}
                      </td>
                      <td>
                        <code className="policy-value">{entry.uid}</code>
                      </td>
                      <td>
                        <strong>{entry.username}</strong>
                      </td>
                      <td>
                        <span
                          className={`account-source account-source--${accountSource}`}
                          title={sourceNotes[accountSource]}
                        >
                          {sourceLabels[accountSource]}
                        </span>
                      </td>
                      <td>
                        <time dateTime={entry.first_seen_at}>
                          {displayTime(entry.first_seen_at)}
                        </time>
                      </td>
                      <td>
                        <time dateTime={entry.last_seen_at}>
                          {displayTime(entry.last_seen_at)}
                        </time>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
