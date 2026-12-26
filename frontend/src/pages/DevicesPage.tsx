import { useEffect, useState } from "react";
import { apiFetch, DeviceItem } from "../api";
import { Badge } from "../components/Badge";

export function DevicesPage() {
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [riskFilter, setRiskFilter] = useState("all");
  const [notice, setNotice] = useState("");

  async function load(filter = riskFilter) {
    const query = filter === "all" ? "" : `?risk=${filter}`;
    setDevices(await apiFetch<DeviceItem[]>(`/api/devices${query}`));
  }

  useEffect(() => {
    load(riskFilter).catch((e) => setNotice(e.message));
  }, [riskFilter]);

  async function quickBan(dev: DeviceItem) {
    setNotice("");
    try {
      await apiFetch("/api/decisions/ban", {
        method: "POST",
        body: JSON.stringify({ ip: dev.ip, mac: dev.mac, reason: `Manual ban from devices view (score ${dev.last_score})` }),
      });
      setNotice(`Banned ${dev.ip} via CrowdSec LAPI.`);
      await load();
    } catch (e) {
      setNotice(e instanceof Error ? e.message : "Ban failed");
    }
  }

  async function quickAllowlist(dev: DeviceItem) {
    setNotice("");
    try {
      await apiFetch("/api/allowlist", {
        method: "POST",
        body: JSON.stringify({ entry_type: "mac", value: dev.mac, note: dev.hostname || dev.ip }),
      });
      setNotice(`Added MAC ${dev.mac} to allowlist.`);
    } catch (e) {
      setNotice(e instanceof Error ? e.message : "Allowlist update failed");
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-semibold">Discovered Devices</h2>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs"
        >
          <option value="all">All risks</option>
          <option value="critical">Critical</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      {notice && (
        <div className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200">{notice}</div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr>
              <th className="px-4 py-2.5">IP / Host</th>
              <th className="px-4 py-2.5">MAC / Vendor</th>
              <th className="px-4 py-2.5">Open Ports</th>
              <th className="px-4 py-2.5">Score</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {devices.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">No devices match this filter.</td>
              </tr>
            ) : (
              devices.map((d) => (
                <tr key={d.mac} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5">
                    <div className="font-mono font-medium">{d.ip}</div>
                    <div className="text-slate-400">{d.hostname || "-"}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-mono">{d.mac}</div>
                    <div className="text-slate-400">{d.vendor || "Unknown"}</div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {d.open_ports.length > 0
                      ? d.open_ports.map((p) => `${p.port}/${p.service || p.protocol}`).join(", ")
                      : "none"}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold">{d.last_score}</span>
                      <Badge value={d.risk_level} />
                    </div>
                  </td>
                  <td className="px-4 py-2.5"><Badge value={d.status} /></td>
                  <td className="px-4 py-2.5">
                    <div className="flex gap-2">
                      <button
                        onClick={() => quickBan(d)}
                        className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-rose-300 hover:bg-rose-500/20"
                      >
                        Ban
                      </button>
                      <button
                        onClick={() => quickAllowlist(d)}
                        className="rounded border border-sky-500/40 bg-sky-500/10 px-2 py-1 text-sky-300 hover:bg-sky-500/20"
                      >
                        Allowlist
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
