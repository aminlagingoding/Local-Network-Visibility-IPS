import { useEffect, useState } from "react";
import { apiFetch, AuditItem } from "../api";
import { Badge } from "../components/Badge";

export function AuditPage() {
  const [rows, setRows] = useState<AuditItem[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    apiFetch<AuditItem[]>("/api/audit")
      .then(setRows)
      .catch((e) => setError(e.message));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-semibold">Webhook HMAC Audit Log</h2>
        <p className="text-xs text-slate-400">Tracks accepted payloads and rejected attempts (invalid signature, expired timestamp, replay).</p>
      </div>
      {error && <div className="text-xs text-rose-300">{error}</div>}
      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Time</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Source IP</th>
              <th className="px-4 py-2.5">Event ID</th>
              <th className="px-4 py-2.5">Reason</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">No audit records yet.</td>
              </tr>
            ) : (
              rows.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                  <td className="px-4 py-2.5"><Badge value={r.status} /></td>
                  <td className="px-4 py-2.5 font-mono">{r.source_ip || "-"}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{r.event_id || "-"}</td>
                  <td className="px-4 py-2.5 text-slate-300">{r.reason}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
