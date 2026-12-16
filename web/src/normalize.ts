import type { Device, EventRecord, InventoryView } from "./types";

export function collection<T>(
  payload: T[] | { devices?: T[]; events?: T[]; items?: T[] } | null | undefined,
  key?: "devices" | "events"
): T[] {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return [];
  const record = payload as { devices?: T[]; events?: T[]; items?: T[] };
  if (key && Array.isArray(record[key])) return record[key] as T[];
  if (Array.isArray(record.items)) return record.items;
  return [];
}

type EventEnvelope = EventRecord & { event?: EventRecord };

export function flattenEvents(
  payload:
    | EventEnvelope[]
    | { events?: EventEnvelope[]; items?: EventEnvelope[] }
    | null
    | undefined
): EventRecord[] {
  return collection(payload, "events").map((record) =>
    record.event ? { ...record.event, received_at: record.received_at } : record
  );
}

export function deviceId(device: Device): string {
  return device.device_id || device.id || device.hostname;
}

function parseObject(value: unknown): Record<string, unknown> {
  if (!value) return {};
  if (typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }
  return {};
}

function first(...values: unknown[]): unknown {
  return values.find((value) => value !== undefined && value !== null && value !== "");
}

function values(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).filter(Boolean);
  if (typeof value === "string" && value.trim()) {
    return value
      .split(/[,|\n]/)
      .map((entry) => entry.trim())
      .filter(Boolean);
  }
  return [];
}

function humanBoolean(value: unknown, trueText = "已启用", falseText = "未启用"): string {
  if (value === true || value === "true" || value === "active" || value === "yes") return trueText;
  if (value === false || value === "false" || value === "inactive" || value === "no") return falseText;
  if (value === undefined || value === null || value === "") return "等待上报";
  return String(value);
}

export function inventoryFor(
  device: Device,
  events: EventRecord[]
): InventoryView {
  const inline = parseObject(device.inventory ?? device.inventory_json);
  const latest = new Map<string, Record<string, string>>();
  const latestAt = new Map<string, number>();
  const id = deviceId(device);
  for (const event of events) {
    if (event.device_id !== id || !event.kind) continue;
    const timestamp = Date.parse(event.collected_at || event.received_at || "");
    const previous = latestAt.get(event.kind);
    if (previous === undefined || Number.isNaN(previous) || (!Number.isNaN(timestamp) && timestamp >= previous)) {
      latest.set(event.kind, event.attributes || {});
      if (!Number.isNaN(timestamp)) latestAt.set(event.kind, timestamp);
    }
  }

  const heartbeat = parseObject(
    first(inline.heartbeat, latest.get("client.heartbeat"))
  ) as Record<string, string>;
  const sudo = parseObject(
    first(
      inline.sudo,
      inline.sudo_inventory,
      latest.get("inventory.sudo")
    )
  );
  const firewall = parseObject(
    first(
      inline.firewall,
      inline.firewall_inventory,
      latest.get("inventory.firewall")
    )
  );
  const patch = parseObject(
    first(
      inline.patch,
      inline.patch_inventory,
      latest.get("inventory.patch")
    )
  );

  const sudoAccounts = [
    ...values(first(sudo.uid_zero_accounts, sudo.accounts, sudo.sudo_accounts, inline.sudo_accounts)),
    ...values(first(sudo.sudo_members, sudo.root_equivalent_accounts))
  ];
  const firewallRules = values(
    first(
      firewall.rules,
      inline.firewall_rules,
      [
        firewall.zone ? `zone: ${firewall.zone}` : "",
        firewall.services ? `services: ${firewall.services}` : "",
        firewall.ports ? `ports: ${firewall.ports}` : "",
        firewall.rule_count ? `${firewall.rule_count} rules` : ""
      ]
        .filter(Boolean)
        .join(", ")
    )
  );

  return {
    os: String(first(device.os, device.os_version, heartbeat.os_name, "Rocky Linux")),
    kernel: String(first(device.kernel, heartbeat.kernel_version, "内核信息等待上报")),
    sudoAccounts: [...new Set(sudoAccounts)],
    firewall: humanBoolean(
      first(
        firewall.active,
        firewall.firewalld_active,
        firewall.service_active,
        firewall.state,
        inline.firewalld_active
      ),
      "firewalld 运行中",
      "firewalld 未运行"
    ),
    firewallRules,
    installedPackages: String(
      first(patch.installed_packages, heartbeat.installed_packages, inline.installed_packages, "—")
    ),
    availableUpdates: String(
      first(
        patch.available_updates,
        patch.security_updates,
        heartbeat.available_updates,
        inline.available_updates,
        "等待仓库元数据"
      )
    ),
    rebootRequired: humanBoolean(
      first(patch.reboot_required, heartbeat.reboot_required, inline.reboot_required),
      "需要重启",
      "无需重启"
    ),
    mounts: values(first(patch.mounts, heartbeat.mounts, inline.mounts))
  };
}

export function isOnline(device: Device, now = Date.now()): boolean {
  if (typeof device.online === "boolean") return device.online;
  if (device.status) {
    return ["online", "active", "healthy"].includes(device.status.toLowerCase());
  }
  const lastSeen = device.last_seen || device.last_seen_at;
  if (!lastSeen) return false;
  const observed = Date.parse(lastSeen);
  return Number.isFinite(observed) && now - observed < 15 * 60 * 1000;
}

export function lastSeen(device: Device): string | undefined {
  return device.last_seen || device.last_seen_at;
}

export function relativeTime(value?: string, now = Date.now()): string {
  if (!value) return "尚未上报";
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) return value;
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  if (seconds < 60) return "刚刚";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86400)} 天前`;
}

export function eventKindLabel(kind?: string): string {
  const labels: Record<string, string> = {
    "client.heartbeat": "客户端心跳",
    "inventory.sudo": "sudo 账号盘点",
    "inventory.firewall": "防火墙盘点",
    "inventory.patch": "补丁状态盘点",
    "process.exec": "进程执行",
    "process.exit": "进程退出",
    "network.connect": "网络连接",
    "content.match": "内容命中",
    "client.degraded": "客户端降级",
    "session.start": "用户登录",
    "session.end": "用户退出",
    "auth.failure": "认证失败",
    "sudo.exec": "sudo 提权",
    "browser.navigation": "网页访问",
    "remote.session.egress": "远程会话回传"
  };
  return (kind && labels[kind]) || kind || "未知事件";
}

export function eventSummary(event: EventRecord): string {
  if (event.kind === "content.match") {
    const content = event.content || event.content_evidence || {};
    const attributes = eventAttributes(event);
    const contentType = content.content_type || content.content_class || attributes.content_type || attributes.content_class;
    const rules = Array.isArray(content.rule_ids)
      ? content.rule_ids.join(", ")
      : attributes.rule_ids || attributes.rule_id;
    const maskedHash = content.masked_hash || attributes.masked_hash;
    return [contentType, rules, maskedHash].filter(Boolean).join(" · ") || "已匹配敏感内容规则，正文未保存";
  }
  if (event.process?.executable) {
    if (event.kind === "process.exit") return `${event.process.executable} 已退出`;
    return [event.process.executable, ...(event.process.args || []).slice(1, 4)].join(" ");
  }
  if (event.flow?.domain || event.flow?.destination_ip) {
    const destination = event.flow.domain || event.flow.destination_ip;
    return `${destination}${event.flow.destination_port ? `:${event.flow.destination_port}` : ""}`;
  }
  if (event.kind === "process.exit") return "进程已退出";
  if (event.kind?.startsWith("inventory.")) return "只读盘点基线";
  if (event.kind === "client.heartbeat") return "客户端状态与资源摘要";
  if (event.kind === "client.degraded") return "部分采集能力降级";
  return "系统审计事件";
}

export function eventActorLabel(event: EventRecord): string {
  if (event.actor_type === "kernel" || event.origin === "kernel") return "内核线程";
  if (event.origin === "argus-agent") return "Argus 采集器";
  if (event.origin === "zabbix") return "Zabbix 监控";
  if (event.actor?.username) return event.actor.username;
  if (event.actor_type === "system") return "系统服务";
  return "系统";
}

export function eventAttributes(event: EventRecord): Record<string, string> {
  return (parseObject(event.attributes ?? event.attributes_json) as Record<string, string>) || {};
}
