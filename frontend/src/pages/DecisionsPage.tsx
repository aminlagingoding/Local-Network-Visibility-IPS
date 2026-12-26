import { FormEvent, useEffect, useState } from "react";
import { apiFetch, DecisionItem } from "../api";

export function DecisionsPage() {
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("Manual ban from Mini-SOC dashboard");
  const [notice, setNotice] = useState("");

  async function load() {
    try {
      const res = await apiFetch<{ ok: boolean; decisions: DecisionItem[] }>("/api/decisions");
      setDecisions(res.decisions || []);
    } catch (e) {
      setNotice(e instanceof Error ? e.message : "Failed to query CrowdSec LAPI");
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleBan(e: FormEvent) {
    e.preventDefault();
    setNotice("");
    try {
      await apiFetch("/api/decisions/ban", {
        method: "POST",
        body: JSON.stringify({ ip: ip.trim(), reason }),
      });
      setIp("");
      setNotice("Ban decision added to CrowdSec LAPI.");
      await load();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Ban failed");
    }
  }

  async function handleUnban(id: number) {
    setNotice("");
    try {
      await apiFetch(`/api/decisions/${id}`, { method: "DELETE" });
      setNotice(`Removed decision #${id}.`);
      await load();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Unban failed");
    }
  }

  return (
    <div className="space-y-4">
      <h2 className="text-xl font-semibold">CrowdSec Decisions</h2>
      {notice && (
        <div className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200">{notice}</div>
      )}

      <form onSubmit={handleBan} className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900 p-4">
        <input
          type="text"
          placeholder="IP address (e.g. 192.168.100.55)"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          required
          className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
        />
        <input
          type="text"
          placeholder="Reason"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          className="flex-1 min-w-[220px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
        />
        <button className="rounded-lg bg-rose-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-rose-500">
          Ban IP
        </button>
      </form>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr>
              <th className="px-4 py-2.5">ID</th>
              <th className="px-4 py-2.5">Value</th>
              <th className="px-4 py-2.5">Type</th>
              <th className="px-4 py-2.5">Duration</th>
              <th className="px-4 py-2.5">Scenario</th>
              <th className="px-4 py-2.5">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {decisions.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">No active bans in CrowdSec LAPI.</td>
              </tr>
            ) : (
              decisions.map((d) => (
                <tr key={d.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 font-mono text-slate-400">{d.id}</td>
                  <td className="px-4 py-2.5 font-mono">{d.value}</td>
                  <td className="px-4 py-2.5">{d.type}</td>
                  <td className="px-4 py-2.5">{d.duration}</td>
                  <td className="px-4 py-2.5 text-slate-400">{d.scenario}</td>
                  <td className="px-4 py-2.5">
                    <button
                      onClick={() => handleUnban(d.id)}
                      className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-emerald-300 hover:bg-emerald-500/20"
                    >
                      Unban
                    </button>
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
