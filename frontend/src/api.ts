export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init.headers || {}),
    },
    ...init,
  });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.detail) message = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      // ignore non-JSON error bodies
    }
    const err = new Error(message) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return res.json() as Promise<T>;
}

export interface PortItem {
  port: number;
  protocol: string;
  service: string;
  version?: string;
  weight?: number;
}

export interface OverviewData {
  total_devices: number;
  high_risk_devices: number;
  pending_events: number;
  active_bans: number;
  crowdsec_ok: boolean;
  rejected_webhooks_24h: number;
  dry_run: boolean;
  recent_events: {
    event_id: string;
    ip: string;
    mac: string;
    score: number;
    risk_level: string;
    action_taken: string;
    resolved_by: string;
    created_at: string;
  }[];
}

export interface DeviceItem {
  mac: string;
  ip: string;
  vendor: string;
  hostname: string;
  last_score: number;
  risk_level: string;
  status: string;
  open_ports: PortItem[];
  last_seen: string;
}

export interface DecisionItem {
  id: number;
  origin: string;
  type: string;
  scope: string;
  value: string;
  duration: string;
  scenario: string;
}

export interface AuditItem {
  id: number;
  event_id: string;
  source_ip: string;
  status: string;
  reason: string;
  created_at: string;
}

export interface PolicySettings {
  medium_threshold: number;
  critical_threshold: number;
  dry_run: boolean;
  ban_duration: string;
  env_protected_ips: string[];
  env_protected_cidrs: string[];
}

export interface AllowlistItem {
  id: number;
  entry_type: "ip" | "cidr" | "mac";
  value: string;
  note: string;
  protected: boolean;
  created_at: string;
}
