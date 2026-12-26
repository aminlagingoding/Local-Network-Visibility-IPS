# Lab Deployment & Test Runbook

Run attack simulations **only** on an **isolated LAN Segment / Host-Only** network inside your Ubuntu Server VM (VMware). Use **Bridged** mode strictly for passive observation.

## 1. Initial Setup (Ubuntu Server VM)
```bash
cp .env.example .env
# Generate strong secrets and paste into .env:
python3 -c "import secrets; print(secrets.token_hex(32))"
docker compose --profile demo config --quiet
```

Start PostgreSQL & CrowdSec first, then register the orchestrator machine and demo-target bouncer key:
```bash
docker compose up -d postgres crowdsec
docker exec crowdsec cscli machines add orchestrator --password "<CROWDSEC_MACHINE_PASSWORD>"
docker exec crowdsec cscli bouncers add demo-target -k "<CROWDSEC_BOUNCER_KEY>"
```
*(Match `<CROWDSEC_MACHINE_PASSWORD>` and `<CROWDSEC_BOUNCER_KEY>` with `.env`.)*

Start the full stack (with `--profile demo` for the isolated `rogue-device` container):
```bash
docker compose --profile demo up -d --build
docker compose ps
```

## 2. Verify NetAlertX Plugin Output Format
```bash
python3 custom_plugins/port_risk_audit/script.py --dry-run-sample
```
Confirm it prints 9 pipe-delimited (`|`) fields.

## 3. Run Webhook & Security Simulator
```bash
set -a; source .env; set +a
python3 webhook_orchestrator/scripts/simulate_webhook.py --scenario all
```
Expected results:
- `low` → `HTTP 200`, `action_taken: logged`
- `medium` → `HTTP 200`, `action_taken: pending_approval` (+ Telegram buttons if enabled)
- `critical` → `HTTP 200`, `would_ban` in `dry_run`, `auto_banned` in `active` mode
- `gateway-allowlist` → `HTTP 200`, `action_taken: allowlisted` (never banned)
- `bad_sig` → `HTTP 401`, recorded in `HMAC Audit` as `invalid_signature`
- `expired` → `HTTP 401`, recorded as `expired_timestamp`
- `replay-2` → `HTTP 409`, recorded as `replayed_nonce`

## 4. Verify Safe Real Blocking via `demo-target`
From `rogue-device` (on isolated `lab_demo` network):
```bash
docker exec lab-rogue-device python -c "import urllib.request; print(urllib.request.urlopen('http://demo-target:8081').read().decode())"
```
Get `lab-rogue-device`'s IP (`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' lab-rogue-device`), ban it from the **Mini-SOC Dashboard → CrowdSec Bans**, then verify:
```bash
docker exec crowdsec cscli decisions list
docker exec lab-rogue-device python -c "import urllib.request; print(urllib.request.urlopen('http://demo-target:8081').read().decode())"
```
Expected: `HTTP Error 403: Forbidden`. Unban from the dashboard when done.

## 5. Optional: Native Host `crowdsec-firewall-bouncer` (NOT in Docker)
Per `AGENTS.md`, **never** run `crowdsec-firewall-bouncer` inside Docker or mount `/var/run/docker.sock`.
If you want host-level `nftables`/`iptables` blocking on the Ubuntu VM:
1. Ensure your SSH admin IP & gateway IP are allowlisted in CrowdSec (`/etc/crowdsec/parsers/s02-enrich/mywhitelists.yaml`) and in `.env`.
2. Install natively via `apt` (`sudo apt install crowdsec-firewall-bouncer-nftables`).
3. Configure `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` to point to `api_url: http://127.0.0.1:8080/` with a dedicated bouncer key (`docker exec crowdsec cscli bouncers add host-vm`).
4. Verify with `sudo systemctl status crowdsec-firewall-bouncer` and `docker exec crowdsec cscli bouncers list`.
