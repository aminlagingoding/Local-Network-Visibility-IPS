# Architecture: Local Network Visibility & Active Defense

```mermaid
flowchart LR
    NA["NetAlertX\n(host network, PUID/PGID 20211)"] --> PL["custom_plugins/port_risk_audit/\n(Python stdlib + Nmap)"]
    PL -->|"last_result.port_risk_audit.log\n(9-column pipe-delimited)"| NA
    PL -->|"POST /api/webhooks/netalertx\nX-Webhook-Signature + X-Timestamp + X-Nonce"| ORC["webhook_orchestrator\n(FastAPI + Argon2 + JWT Cookie)"]
    ORC <--> DB[("PostgreSQL")]
    ORC <-->|"Long-Polling\n(Inline Buttons)"| TG["Telegram Admin Bot"]
    ORC <-->|"LAPI /v1/alerts & /v1/decisions"| CS["CrowdSec LAPI"]
    CS --> DT["demo_target\n(HTTP 200 / 403 check)"]
    CS -.->|"Optional: native systemd on VM host\n(never inside Docker)"| HB["Ubuntu Host\ncrowdsec-firewall-bouncer"]
    UI["frontend/\nReact + Vite + Tailwind"] <--> ORC
```

## Security Controls
- **Webhook trust boundary**: `X-Webhook-Signature` (`sha256=<hex>` over `timestamp.nonce.raw_body`) verified with `hmac.compare_digest` before JSON parsing; timestamp skew check + PostgreSQL `used_nonces` table prevent replay attacks; `event_id` uniqueness ensures idempotency.
- **Least privilege**: NetAlertX runs with `cap_drop: [ALL]` (+ minimal network/user-drop caps), `read_only: true`, and `PUID/PGID: 20211`. CrowdSec mounts persistent volumes only and **never** mounts `/var/run/docker.sock`.
- **Allowlist enforcement**: Gateway IP, env allowlist IPs/CIDRs, and DB allowlist entries are verified before every auto-ban, dashboard manual ban, and Telegram inline Ban action.
- **Auth**: Local admin password hashed with Argon2; JWT stored in `HttpOnly`, `SameSite=Lax` cookie.

## Non-Gateway Scope Note
On a single non-gateway Linux host, a CrowdSec bouncer blocks traffic **to/from that host and `demo_target`**, not lateral traffic between other LAN devices. LAN-wide blocking requires deploying a bouncer on the router/gateway (e.g., OPNsense, OpenWrt, MikroTik).
