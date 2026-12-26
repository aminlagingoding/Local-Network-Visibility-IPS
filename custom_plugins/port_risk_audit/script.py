#!/usr/bin/env python3
"""NetAlertX custom plugin: Nmap port risk audit + HMAC-SHA256 webhook sender.

Uses Python standard library only (no requirements.txt inside custom_plugins/).
Writes pipe-delimited 9-column records to /tmp/log/plugins/last_result.port_risk_audit.log.
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

PLUGIN_NAME = "port_risk_audit"
RESULT_LOG = Path(f"/tmp/log/plugins/last_result.{PLUGIN_NAME}.log")
STATE_FILE = Path(f"/tmp/{PLUGIN_NAME}_state.json")
NETALERTX_DB = Path(os.environ.get("NETALERTX_DB_PATH", "/data/db/app.db"))

PORT_WEIGHTS: dict[int, tuple[int, str]] = {
    23: (35, "Telnet cleartext exposed"),
    2323: (30, "Alt-Telnet mock port exposed"),
    2375: (50, "Unencrypted Docker API exposed"),
    445: (30, "SMB exposed on LAN"),
    4445: (25, "Alt-SMB mock port exposed"),
    3389: (30, "RDP exposed"),
    5900: (25, "VNC exposed"),
    6379: (35, "Redis exposed"),
    27017: (30, "MongoDB exposed"),
    3306: (25, "MySQL exposed"),
    5432: (25, "PostgreSQL exposed"),
    21: (20, "FTP cleartext exposed"),
    22: (10, "SSH exposed"),
    80: (5, "HTTP exposed"),
    8080: (10, "Alt-HTTP exposed"),
}

NMAP_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$")


def sanitize_pipe(value: str) -> str:
    return str(value).replace("|", "/").replace("\r", " ").replace("\n", " ").strip()


def is_randomized_mac(mac: str) -> bool:
    parts = mac.strip().split(":")
    if len(parts) != 6:
        return False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def compute_risk(open_ports: list[dict], vendor: str, mac: str) -> tuple[int, list[str]]:
    score = 0
    findings: list[str] = []
    for entry in open_ports:
        port = int(entry["port"])
        weight, note = PORT_WEIGHTS.get(port, (3, f"Open port {port}/{entry.get('protocol', 'tcp')}"))
        entry["weight"] = weight
        score += weight
        findings.append(f"{port}: {note} (+{weight})")

    if not vendor or vendor.lower() in {"unknown", "(unknown)", "n/a"}:
        score += 10
        findings.append("Unknown MAC vendor (+10)")
    if is_randomized_mac(mac):
        score += 10
        findings.append("Locally administered/randomized MAC (+10)")

    return min(score, 100), findings


def parse_nmap_output(output: str) -> list[dict]:
    ports: list[dict] = []
    for line in output.splitlines():
        match = NMAP_PORT_RE.match(line.strip())
        if not match:
            continue
        ports.append(
            {
                "port": int(match.group(1)),
                "protocol": match.group(2),
                "service": match.group(3),
                "version": (match.group(4) or "").strip(),
                "weight": 0,
            }
        )
    return ports


def run_nmap_scan(ip: str, timeout_s: int = 45) -> list[dict]:
    ipaddress.ip_address(ip)
    cmd = ["nmap", "-sT", "-sV", "--top-ports", "100", "-T3", "--host-timeout", "30s", ip]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap failed ({proc.returncode}): {proc.stderr.strip()[:200]}")
    return parse_nmap_output(proc.stdout)


def format_result_line(mac: str, ip: str, vendor: str, score: int, risk_level: str, open_ports: list[dict], findings: list[str]) -> str:
    """Return a valid 9-column pipe-delimited record for NetAlertX."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    port_summary = ",".join(f"{p['port']}/{p['service']}" for p in open_ports) or "none"
    extra = "; ".join(findings)[:200]
    cols = [
        mac,                 # 1: OBJECT_PRIMARY_ID
        ip,                  # 2: OBJECT_SECONDARY_ID
        now_str,             # 3: DATE_TIME
        str(score),          # 4: WATCHED_VALUE_1
        risk_level,          # 5: WATCHED_VALUE_2
        port_summary,        # 6: WATCHED_VALUE_3
        vendor or "Unknown", # 7: WATCHED_VALUE_4
        extra,               # 8: EXTRA
        mac,                 # 9: FOREIGN_KEY
    ]
    return "|".join(sanitize_pipe(c) for c in cols)


def sign_payload(secret: str, timestamp: str, nonce: str, raw_body: bytes) -> str:
    message = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def send_webhook(url: str, secret: str, payload: dict) -> int:
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    signature = sign_payload(secret, timestamp, nonce, raw_body)

    req = urllib.request.Request(
        url,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Signature": signature,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return int(resp.status)


def load_state() -> dict[str, float]:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict[str, float]) -> None:
    try:
        STATE_FILE.write_text(json.dumps(state), encoding="utf-8")
    except OSError:
        pass


def fetch_candidate_devices(db_path: Path) -> list[dict]:
    if not db_path.exists():
        return []
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT devMac, devLastIP, devVendor, devName
            FROM Devices
            WHERE devPresentLastScan = 1 AND devLastIP IS NOT NULL AND devLastIP != ''
            """
        ).fetchall()
        return [
            {
                "mac": (r["devMac"] or "").strip().lower(),
                "ip": (r["devLastIP"] or "").strip(),
                "vendor": (r["devVendor"] or "Unknown").strip(),
                "hostname": (r["devName"] or "").strip(),
            }
            for r in rows
        ]
    finally:
        conn.close()


def risk_label(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "medium"
    return "low"


def write_results(lines: list[str], out_path: Path = RESULT_LOG) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="NetAlertX Port Risk Audit plugin")
    parser.add_argument("--dry-run-sample", action="store_true", help="Emit a sample 9-column record to stdout without nmap/webhook.")
    parser.add_argument("--output-file", default=str(RESULT_LOG), help="Override result log path.")
    args = parser.parse_args()

    if args.dry_run_sample:
        sample_ports = parse_nmap_output("23/tcp open telnet\n445/tcp open microsoft-ds\n80/tcp open http")
        score, findings = compute_risk(sample_ports, "Unknown", "02:aa:bb:cc:dd:ee")
        line = format_result_line("02:aa:bb:cc:dd:ee", "192.168.100.55", "Unknown", score, risk_label(score), sample_ports, findings)
        print(line)
        return 0

    webhook_url = os.environ.get("ORCHESTRATOR_WEBHOOK_URL", "").strip()
    webhook_secret = os.environ.get("WEBHOOK_SECRET", "").strip()
    cooldown = int(os.environ.get("PORT_RISK_COOLDOWN_SECONDS", "300"))

    if not webhook_url or not webhook_secret:
        print("Missing ORCHESTRATOR_WEBHOOK_URL or WEBHOOK_SECRET", file=sys.stderr)
        return 1

    state = load_state()
    now = time.time()
    result_lines: list[str] = []

    for dev in fetch_candidate_devices(NETALERTX_DB):
        mac, ip = dev["mac"], dev["ip"]
        if not mac or not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if now - float(state.get(mac, 0)) < cooldown:
            continue

        try:
            open_ports = run_nmap_scan(ip)
        except Exception as exc:
            print(f"Scan error for {ip}: {exc}", file=sys.stderr)
            continue

        score, findings = compute_risk(open_ports, dev["vendor"], mac)
        level = risk_label(score)
        result_lines.append(format_result_line(mac, ip, dev["vendor"], score, level, open_ports, findings))

        payload = {
            "event_id": str(uuid.uuid4()),
            "mac": mac,
            "ip": ip,
            "vendor": dev["vendor"],
            "hostname": dev["hostname"],
            "open_ports": open_ports,
            "score": score,
            "findings": findings,
        }
        try:
            send_webhook(webhook_url, webhook_secret, payload)
            state[mac] = now
        except urllib.error.URLError as exc:
            print(f"Webhook delivery failed for {ip}: {exc}", file=sys.stderr)

    write_results(result_lines, Path(args.output_file))
    save_state(state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
