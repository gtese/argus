import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ChevronRight, ListFilter, RotateCcw } from "lucide-react";
import { ApiError, api } from "./api";
import { Button } from "./components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "./components/ui/dialog";
import { deviceId } from "./normalize";
import { formatBytes, formatTimestamp } from "./postureFormat";
import type { Device, RemoteTransferPage, RemoteTransferRow } from "./types";
import "./remote-drill.css";

export type DrillMode = "session" | "bytes" | "account" | "protocol";
export type DrillScope = {
  mode: DrillMode;
  since: string;
  until: string;
  range: string;
  risk: string;
  riskLabel: string;
  server: string;
  search: string;
};

const groups = { session: "会话", account: "账号", protocol: "协议", event: "原始事件" };
const pageSize = 25;
const MiB = 1024 * 1024;
const empty = { device_id: "", account: "", protocol: "", target: "", file: "", process: "", min: "", max: "", q: "" };
type Filters = typeof empty;
type View = {
  group: keyof typeof groups;
  filters: Filters;
  sort: "time" | "bytes";
  page: number;
  session?: string;
};

function paramsFor(scope: DrillScope, view: View) {
  const params = new URLSearchParams({
    group: view.group, sort: view.sort, limit: String(pageSize),
    offset: String(view.page * pageSize), until: scope.until
  });
  if (scope.since) params.set("since", scope.since);
  if (scope.risk !== "all") params.set("risk", scope.risk);
  if (view.session) params.set("session", view.session);
  const { min, max, ...filters } = view.filters;
  if (min) params.set("min_bytes", String(Math.ceil(Number(min) * MiB)));
  if (max) params.set("max_bytes", String(Math.floor(Number(max) * MiB)));
  for (const [key, value] of Object.entries(filters)) {
    if (value.trim()) params.set(key, value.trim());
  }
  return params;
}

export default function RemoteDrill({ scope, devices, onSignedOut, onClose }: {
  scope: DrillScope;
  devices: Device[];
  onSignedOut: () => void;
  onClose: () => void;
}) {
  const initial: View = {
    group: scope.mode === "bytes" ? "session" : scope.mode,
    sort: scope.mode === "bytes" ? "bytes" : "time",
    filters: { ...empty, device_id: scope.server, q: scope.search }, page: 0
  };
  const [collapsed, setCollapsed] = useState(false);
  const [view, setView] = useState(initial);
  const [history, setHistory] = useState<View[]>([]);
  const [draft, setDraft] = useState(initial.filters);
  const [result, setResult] = useState<RemoteTransferPage | null>(null);
  const [error, setError] = useState("");
  const [validation, setValidation] = useState("");
  const table = useRef<HTMLDivElement>(null);
  const { group, filters, page } = view;
  const grouped = group === "account" || group === "protocol";
  const evidence = group === "event";
  const pages = Math.max(1, Math.ceil((result?.total || 0) / pageSize));
  const dirty = (Object.keys(draft) as (keyof Filters)[]).some(key => draft[key] !== filters[key]);

  useEffect(() => {
    const controller = new AbortController();
    setError("");
    setResult(null);
    if (table.current) table.current.scrollTop = 0;
    api.remoteTransfers(paramsFor(scope, view), controller.signal).then(data => {
      if (controller.signal.aborted) return;
      if (!Array.isArray(data?.items)) throw new Error("Invalid response");
      setResult(data);
    }).catch(reason => {
      if (controller.signal.aborted) return;
      if (reason instanceof ApiError && reason.status === 401) onSignedOut();
      else setError("回传明细加载失败，请重试。");
    });
    return () => controller.abort();
  }, [scope, view, onSignedOut]);

  function navigate(next: View) {
    setValidation("");
    setDraft(next.filters);
    setView(next);
  }

  function inspect(row: RemoteTransferRow) {
    setHistory([...history, view]);
    if (grouped) {
      navigate({ ...view, group: "session", page: 0, filters: { ...filters, [group]: row.key } });
    } else {
      navigate({ ...view, group: "event", page: 0, sort: "time", session: row.key });
    }
  }

  function field(key: keyof Filters) {
    return { value: draft[key], onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
      setDraft({ ...draft, [key]: e.target.value });
      setValidation("");
    } };
  }

  const activeFilters = Object.values(filters).filter(value => value.trim()).length;
  const unit = { session: "个会话", account: "个账号", event: "条原始事件", protocol: "种协议" }[group];

  return (
    <Dialog open onOpenChange={open => { if (!open) onClose(); }}>
      <DialogContent className="remote-drill w-[min(1240px,calc(100vw-2rem))] gap-3 p-5">
        <header>
          <div className="rd-heading">
            <DialogTitle>回传审计 · {groups[group]}明细</DialogTitle>
            {!evidence && <button type="button" aria-expanded={!collapsed} aria-controls="rd-filters"
              onClick={() => setCollapsed(!collapsed)}>
              {collapsed ? "展开筛选" : "收起筛选"}{activeFilters ? ` (${activeFilters})` : ""}
            </button>}
          </div>
          <DialogDescription>
            {scope.range} · {scope.riskLabel} · 截至 {formatTimestamp(scope.until)}
            {evidence && <> · 会话 {view.session}</>}
          </DialogDescription>
        </header>
        {!evidence && !collapsed && <form id="rd-filters" className="rd-form" onSubmit={e => {
          e.preventDefault();
          if (draft.min && draft.max && Math.ceil(Number(draft.min) * MiB) > Math.floor(Number(draft.max) * MiB)) {
            setValidation("最小流量不能大于最大流量。");
            return;
          }
          navigate({ ...view, page: 0, filters: draft });
        }}>
          <label>服务器<select {...field("device_id")}>
            <option value="">全部服务器</option>
            {devices.map(d => <option value={deviceId(d)} key={deviceId(d)}>{d.hostname || deviceId(d)}</option>)}
          </select></label>
          <label>账号<input {...field("account")} placeholder="完整账号，不含域" /></label>
          <label>协议<select {...field("protocol")}>
            <option value="">全部协议</option>
            <option value="ssh">SSH（含 SFTP）</option>
            <option value="rdp">RDP</option>
            {draft.protocol && !["ssh", "rdp"].includes(draft.protocol) &&
              <option value={draft.protocol}>{draft.protocol.toUpperCase()}</option>}
          </select></label>
          <label>目标<input {...field("target")} placeholder="IP 或计算机名" /></label>
          <label>传输进程<input {...field("process")} placeholder="如 sftp-server" /></label>
          <label>文件名或路径<input {...field("file")} placeholder="如 .zip 或 /data/" /></label>
          <label>最小流量 (MiB)<input {...field("min")} type="number" min="0" max="8589934591" step="any" placeholder="不限" /></label>
          <label>最大流量 (MiB)<input {...field("max")} type="number" min="0" max="8589934591" step="any" placeholder="不限" /></label>
          <label>关键词<input {...field("q")} placeholder="搜索事件内容" /></label>
          <div className="rd-actions">
            <Button type="button" variant="secondary" title="恢复总览条件" onClick={() => {
              setHistory([]); navigate(initial);
            }}><RotateCcw />重置</Button>
            <Button type="submit"><ListFilter />筛选</Button>
          </div>
          {validation && <span className="rd-invalid" role="alert">{validation}</span>}
        </form>}
        <div className="rd-toolbar">
          {history.length > 0 && <Button variant="secondary" size="sm" onClick={() => {
            navigate(history[history.length - 1]); setHistory(history.slice(0, -1));
          }}><ArrowLeft />返回{groups[history[history.length - 1].group]}</Button>}
          <strong role="status">{result ? `共 ${result.total} ${unit}` : error ? "加载失败" : "正在查询…"}</strong>
          {!evidence && <>
            <div className="rd-modes" aria-label="分组方式" role="group">
              {(["session", "account", "protocol"] as const).map(mode =>
                <button key={mode} type="button" aria-pressed={group === mode} disabled={dirty}
                  onClick={() => { setHistory([]); navigate({ ...view, group: mode, page: 0 }); }}>{groups[mode]}</button>)}
            </div>
            <select aria-label="明细排序" value={view.sort} disabled={dirty}
              onChange={e => navigate({ ...view, sort: e.target.value as View["sort"], page: 0 })}>
              <option value="time">最近回传优先</option><option value="bytes">回传流量从大到小</option>
            </select>
          </>}
        </div>
        <div className="rd-scroll" ref={table} aria-busy={!result && !error}>
          {error && <div role="alert">{error} <Button variant="outline" onClick={() => setView({ ...view })}>重试</Button></div>}
          {result?.total === 0 && <p>没有符合条件的{groups[group]}，请调整筛选条件。</p>}
          {result && result.items.length > 0 && <table aria-label={`${groups[group]}明细`}>
            <thead><tr>
              <th>{evidence ? "采集时间" : "最近回传"}</th>
              {grouped ? <><th>{groups[group]}</th><th>会话数</th></> :
                <><th>服务器</th><th>账号</th><th>协议</th><th>目标</th></>}
              {evidence ? <><th>传输进程</th><th>文件 / 路径</th></> : <><th>已知文件名数</th><th>事件数</th></>}
              <th>回传流量</th><th>{evidence ? "事件 ID" : "操作"}</th>
            </tr></thead>
            <tbody>{result.items.map(row =>
              <tr key={row.key}>
                <td>{formatTimestamp(row.last_at)}</td>
                {grouped ? <><td><b>{group === "protocol" ? row.key.toUpperCase() || "未知" : row.key}</b></td><td>{row.sessions}</td></> :
                  <><td>{row.hostname}</td><td>{row.account || "未知"}</td><td>{row.protocol.toUpperCase() || "未知"}</td><td>{row.target || "未采集"}</td></>}
                {evidence ? <><td>{row.process || "未采集"}</td><td>{row.files.split("|").join("、") || "未采集"}{row.path && <small>{row.path}</small>}</td></> :
                  <><td>{row.file_count || "未采集"}</td><td>{row.events}</td></>}
                <td title={row.measured ? `${row.bytes} B` : undefined}>{row.measured ? formatBytes(row.bytes) : "未采集"}</td>
                <td>{evidence ? <code>{row.key}</code> :
                  <Button variant="ghost" size="sm" disabled={dirty || (grouped && !row.key)}
                    aria-label={`查看${grouped ? "会话" : "事件"} ${row.key}`}
                    onClick={() => inspect(row)}>{grouped ? "查看会话" : "查看事件"}<ChevronRight /></Button>}</td>
              </tr>
            )}</tbody>
          </table>}
        </div>
        <footer className="rd-toolbar">
          <span>{dirty ? "条件已修改，请在筛选区点击「筛选」更新结果。" : evidence ?
            "仅显示符合筛选条件的事件，未采集的文件名和路径无法还原。" :
            "各条件同时生效。流量按匹配事件在每个会话内累加，文件名去重计数。"}</span>
          <div className="rd-actions">
            <Button variant="secondary" size="sm" disabled={dirty || !result || page === 0}
              onClick={() => navigate({ ...view, page: page - 1 })}>上一页</Button>
            <span>{page + 1} / {pages}</span>
            <Button variant="secondary" size="sm" disabled={dirty || !result || page + 1 >= pages}
              onClick={() => navigate({ ...view, page: page + 1 })}>下一页</Button>
          </div>
        </footer>
      </DialogContent>
    </Dialog>
  );
}
