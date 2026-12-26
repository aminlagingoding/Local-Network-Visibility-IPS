import { useEffect, useState } from "react";
import { Activity, Ban, FileCheck2, LogOut, Server, Settings, Shield } from "lucide-react";
import { apiFetch } from "./api";
import { AuditPage } from "./pages/AuditPage";
import { DecisionsPage } from "./pages/DecisionsPage";
import { DevicesPage } from "./pages/DevicesPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SettingsPage } from "./pages/SettingsPage";

type Tab = "overview" | "devices" | "decisions" | "audit" | "settings";

const NAV: { id: Tab; label: string; icon: typeof Activity }[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "devices", label: "Devices", icon: Server },
  { id: "decisions", label: "CrowdSec Bans", icon: Ban },
  { id: "audit", label: "HMAC Audit", icon: FileCheck2 },
  { id: "settings", label: "Settings", icon: Settings },
];

export default function App() {
  const [user, setUser] = useState<string | null>(null);
  const [checking, setChecking] = useState(true);
  const [tab, setTab] = useState<Tab>("overview");

  useEffect(() => {
    apiFetch<{ username: string }>("/api/auth/me")
      .then((res) => setUser(res.username))
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, []);

  async function logout() {
    await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    setUser(null);
  }

  if (checking) {
    return <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">Checking session...</div>;
  }
  if (!user) {
    return <LoginPage onLoggedIn={(u) => setUser(u)} />;
  }

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-56 flex-col border-r border-slate-800 bg-slate-900 p-4 md:flex">
        <div className="mb-6 flex items-center gap-2.5">
          <div className="rounded-lg bg-emerald-500/15 p-1.5 text-emerald-400">
            <Shield className="h-5 w-5" />
          </div>
          <span className="text-sm font-semibold">Mini-SOC</span>
        </div>
        <nav className="flex-1 space-y-1">
          {NAV.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                tab === id
                  ? "bg-emerald-500/15 text-emerald-300"
                  : "text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              }`}
            >
              <Icon className="h-4 w-4" />
              {label}
            </button>
          ))}
        </nav>
        <div className="border-t border-slate-800 pt-3">
          <div className="mb-2 text-xs text-slate-400">Signed in as <span className="text-slate-200">{user}</span></div>
          <button
            onClick={logout}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-rose-300"
          >
            <LogOut className="h-3.5 w-3.5" /> Logout
          </button>
        </div>
      </aside>

      <main className="flex-1 p-5 md:p-8">
        <div className="mb-4 flex gap-2 overflow-x-auto md:hidden">
          {NAV.map(({ id, label }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`whitespace-nowrap rounded-lg px-3 py-1.5 text-xs ${
                tab === id ? "bg-emerald-600 text-white" : "bg-slate-900 text-slate-300"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        {tab === "overview" && <OverviewPage />}
        {tab === "devices" && <DevicesPage />}
        {tab === "decisions" && <DecisionsPage />}
        {tab === "audit" && <AuditPage />}
        {tab === "settings" && <SettingsPage />}
      </main>
    </div>
  );
}
