import { useEffect, useState } from "react";
import { AlertTriangle, Ban, RefreshCw, Server, ShieldAlert } from "lucide-react";
import { apiFetch, OverviewData } from "../api";
import { Badge } from "../components/Badge";

export function OverviewPage() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState("");

  async function load() {
    try {
      setError("");
      setData(await apiFetch<OverviewData>("/api/overview"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load overview");
    }
  }

  useEffect(() => {
    load();
  }, []);

  if (error) {
    return <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">{error}</div>;
  }
  if (!data) {
    return <div className="text-sm text-slate-400">Loading overview...</div>;
  }

  const cards = [
    { label: "Total Devices", value: data.total_devices, icon: Server, tone: "text-sky-400" },
    { label: "Medium/Critical Assets", value: data.high_risk_devices, icon: AlertTriangle, tone: "text-amber-400" },
    { label: "CrowdSec Active Bans", value: data.crowdsec_ok ? data.active_bans : "Offline", icon: Ban, tone: "text-rose-400" },
    { label: "Rejected Webhooks (24h)", value: data.rejected_webhooks_24h, icon: ShieldAlert, tone: "text-fuchsia-400" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Security Overview</h2>
          <p className="text-xs text-slate-400">Layer-2 visibility, Nmap risk pipeline, and active mitigation status.</p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`rounded-full border px-3 py-1 text-xs font-medium ${
              data.dry_run
                ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                : "border-rose-500/40 bg-rose-500/15 text-rose-300"
            }`}
          >
            {data.dry_run ? "MODE: DRY-RUN" : "MODE: ACTIVE BAN"}
          </span>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map(({ label, value, icon: Icon, tone }) => (
          <div key={label} className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">{label}</span>
              <Icon className={`h-4 w-4 ${tone}`} />
            </div>
            <div className="mt-2 text-2xl font-semibold">{value}</div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900">
        <div className="border-b border-slate-800 px-4 py-3 text-sm font-medium">
          Recent Risk Events {data.pending_events > 0 && <span className="ml-2 text-xs text-amber-300">({data.pending_events} pending)</span>}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">IP</th>
                <th className="px-4 py-2.5">MAC</th>
                <th className="px-4 py-2.5">Score</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.recent_events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    No events received yet. Run NetAlertX plugin or simulate_webhook.py.
                  </td>
                </tr>
              ) : (
                data.recent_events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-mono">{ev.ip}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">{ev.mac}</td>
                    <td className="px-4 py-2.5 font-semibold">{ev.score}</td>
                    <td className="px-4 py-2.5"><Badge value={ev.risk_level} /></td>
                    <td className="px-4 py-2.5"><Badge value={ev.action_taken} /></td>
                    <td className="px-4 py-2.5 text-slate-400">{new Date(ev.created_at).toLocaleString()}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
