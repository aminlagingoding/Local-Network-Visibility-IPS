const STYLES: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  accepted: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  invalid_signature: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  expired_timestamp: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  replayed_nonce: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  duplicate: "bg-slate-500/20 text-slate-300 border-slate-500/30",
  banned: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  auto_banned: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  manual_banned: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  would_ban: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  pending_approval: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  allowlisted: "bg-sky-500/15 text-sky-300 border-sky-500/30",
};

export function Badge({ value }: { value: string }) {
  const cls = STYLES[value] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {value.replace(/_/g, " ")}
    </span>
  );
}
