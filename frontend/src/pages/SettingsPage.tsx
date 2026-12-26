import { FormEvent, useEffect, useState } from "react";
import { AllowlistItem, apiFetch, PolicySettings } from "../api";

export function SettingsPage() {
  const [policy, setPolicy] = useState<PolicySettings | null>(null);
  const [allowlist, setAllowlist] = useState<AllowlistItem[]>([]);
  const [entryType, setEntryType] = useState<"ip" | "cidr" | "mac">("ip");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const [notice, setNotice] = useState("");

  async function load() {
    const [p, a] = await Promise.all([
      apiFetch<PolicySettings>("/api/settings"),
      apiFetch<AllowlistItem[]>("/api/allowlist"),
    ]);
    setPolicy(p);
    setAllowlist(a);
  }

  useEffect(() => {
    load().catch((e) => setNotice(e.message));
  }, []);

  async function savePolicy(e: FormEvent) {
    e.preventDefault();
    if (!policy) return;
    setNotice("");
    try {
      await apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          medium_threshold: Number(policy.medium_threshold),
          critical_threshold: Number(policy.critical_threshold),
          dry_run: policy.dry_run,
          ban_duration: policy.ban_duration,
        }),
      });
      setNotice("Policy settings saved.");
      await load();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Failed to save settings");
    }
  }

  async function addEntry(e: FormEvent) {
    e.preventDefault();
    setNotice("");
    try {
      await apiFetch("/api/allowlist", {
        method: "POST",
        body: JSON.stringify({ entry_type: entryType, value: value.trim(), note }),
      });
      setValue("");
      setNote("");
      setNotice("Allowlist entry added.");
      await load();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Failed to add entry");
    }
  }

  async function removeEntry(id: number) {
    setNotice("");
    try {
      await apiFetch(`/api/allowlist/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Failed to remove entry");
    }
  }

  if (!policy) return <div className="text-sm text-slate-400">Loading settings...</div>;

  return (
    <div className="space-y-6">
      <h2 className="text-xl font-semibold">Policy Settings & Allowlist</h2>
      {notice && (
        <div className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200">{notice}</div>
      )}

      <form onSubmit={savePolicy} className="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <label className="text-xs text-slate-300">
            Medium Threshold (Alert + Approval)
            <input
              type="number"
              min={1}
              max={99}
              value={policy.medium_threshold}
              onChange={(e) => setPolicy({ ...policy, medium_threshold: Number(e.target.value) })}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="text-xs text-slate-300">
            Critical Threshold (Auto-Ban)
            <input
              type="number"
              min={2}
              max={100}
              value={policy.critical_threshold}
              onChange={(e) => setPolicy({ ...policy, critical_threshold: Number(e.target.value) })}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="text-xs text-slate-300">
            Ban Duration (e.g. 4h, 30m)
            <input
              type="text"
              value={policy.ban_duration}
              onChange={(e) => setPolicy({ ...policy, ban_duration: e.target.value })}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
        </div>

        <label className="flex items-center gap-2 text-xs text-slate-200">
          <input
            type="checkbox"
            checked={policy.dry_run}
            onChange={(e) => setPolicy({ ...policy, dry_run: e.target.checked })}
            className="h-4 w-4 accent-emerald-500"
          />
          Dry-run mode (log & notify <code>would_ban</code> instead of pushing auto-bans to CrowdSec LAPI)
        </label>

        <button className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500">
          Save Policy
        </button>
      </form>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-4">
        <h3 className="text-sm font-medium">Protected Allowlist (IP / CIDR / MAC)</h3>
        <form onSubmit={addEntry} className="flex flex-wrap gap-2">
          <select
            value={entryType}
            onChange={(e) => setEntryType(e.target.value as "ip" | "cidr" | "mac")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
          >
            <option value="ip">IP</option>
            <option value="cidr">CIDR</option>
            <option value="mac">MAC</option>
          </select>
          <input
            type="text"
            placeholder="Value"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            required
            className="flex-1 min-w-[160px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
          />
          <input
            type="text"
            placeholder="Note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className="flex-1 min-w-[160px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
          />
          <button className="rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500">
            Add
          </button>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-3 py-2">Type</th>
                <th className="px-3 py-2">Value</th>
                <th className="px-3 py-2">Note</th>
                <th className="px-3 py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {allowlist.map((a) => (
                <tr key={a.id}>
                  <td className="px-3 py-2 uppercase text-slate-400">{a.entry_type}</td>
                  <td className="px-3 py-2 font-mono">{a.value}</td>
                  <td className="px-3 py-2 text-slate-400">{a.note}</td>
                  <td className="px-3 py-2">
                    {a.protected ? (
                      <span className="text-sky-400">Protected</span>
                    ) : (
                      <button
                        onClick={() => removeEntry(a.id)}
                        className="rounded border border-rose-500/40 px-2 py-0.5 text-rose-300 hover:bg-rose-500/15"
                      >
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
