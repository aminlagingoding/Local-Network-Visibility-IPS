#!/usr/bin/env python3
"""CLI simulator for testing HMAC-SHA256 webhook verification, replay protection, and policy tiers."""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.request
import uuid


def sign(secret: str, ts: str, nonce: str, raw_body: bytes) -> str:
    msg = f"{ts}.{nonce}.".encode("utf-8") + raw_body
    return "sha256=" + hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def post_event(url: str, payload: dict, sig: str, ts: str, nonce: str) -> tuple[int, str]:
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig,
            "X-Timestamp": ts,
            "X-Nonce": nonce,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return int(resp.status), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return int(err.code), err.read().decode("utf-8")


def sample_payload(ip: str, mac: str, score: int, ports: list[dict]) -> dict:
    return {
        "event_id": f"sim-{uuid.uuid4().hex[:12]}",
        "mac": mac,
        "ip": ip,
        "vendor": "Unknown" if score >= 40 else "LabVendor",
        "hostname": f"sim-{score}",
        "open_ports": ports,
        "score": score,
        "findings": [f"Simulated risk score {score}"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulate NetAlertX HMAC webhooks")
    parser.add_argument("--url", default=os.environ.get("ORCHESTRATOR_WEBHOOK_URL", "http://127.0.0.1:8000/api/webhooks/netalertx"))
    parser.add_argument("--secret", default=os.environ.get("WEBHOOK_SECRET", ""))
    parser.add_argument(
        "--scenario",
        choices=["all", "low", "medium", "critical", "bad_sig", "expired", "replay", "gateway"],
        default="all",
    )
    parser.add_argument("--gateway-ip", default=os.environ.get("GATEWAY_IP", "192.168.100.1"))
    args = parser.parse_args()

    if not args.secret:
        raise SystemExit("Set --secret or WEBHOOK_SECRET env var")

    def run_valid(label: str, ip: str, mac: str, score: int, ports: list[dict], nonce: str | None = None, ts_offset: int = 0):
        payload = sample_payload(ip, mac, score, ports)
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ts = str(int(time.time()) + ts_offset)
        n = nonce or secrets.token_hex(12)
        code, body = post_event(args.url, payload, sign(args.secret, ts, n, raw), ts, n)
        print(f"[{label}] HTTP {code} -> {body}")
        return ts, n, payload

    if args.scenario in ("all", "low"):
        run_valid("low", "192.168.100.20", "aa:bb:cc:00:00:20", 15, [{"port": 80, "protocol": "tcp", "service": "http"}])

    if args.scenario in ("all", "medium"):
        run_valid("medium", "192.168.100.45", "02:bb:cc:00:00:45", 55, [{"port": 3389, "protocol": "tcp", "service": "ms-wbt-server"}])

    if args.scenario in ("all", "critical"):
        run_valid(
            "critical",
            "192.168.100.55",
            "02:bb:cc:00:00:55",
            85,
            [
                {"port": 23, "protocol": "tcp", "service": "telnet"},
                {"port": 445, "protocol": "tcp", "service": "microsoft-ds"},
            ],
        )

    if args.scenario in ("all", "gateway"):
        run_valid("gateway-allowlist", args.gateway_ip, "aa:bb:cc:00:00:01", 95, [{"port": 23, "protocol": "tcp", "service": "telnet"}])

    if args.scenario in ("all", "bad_sig"):
        payload = sample_payload("192.168.100.66", "02:bb:cc:00:00:66", 90, [])
        ts, n = str(int(time.time())), secrets.token_hex(12)
        code, body = post_event(args.url, payload, "sha256=" + "0" * 64, ts, n)
        print(f"[bad_sig] HTTP {code} -> {body}")

    if args.scenario in ("all", "expired"):
        run_valid("expired", "192.168.100.77", "02:bb:cc:00:00:77", 80, [], ts_offset=-900)

    if args.scenario in ("all", "replay"):
        shared_nonce = secrets.token_hex(12)
        run_valid("replay-1", "192.168.100.88", "02:bb:cc:00:00:88", 20, [], nonce=shared_nonce)
        run_valid("replay-2", "192.168.100.88", "02:bb:cc:00:00:88", 20, [], nonce=shared_nonce)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
