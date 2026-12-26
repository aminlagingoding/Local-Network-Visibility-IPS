#!/usr/bin/env python3
"""Minimal HTTP demo target protected by CrowdSec LAPI decisions lookup."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAPI_URL = os.environ.get("CROWDSEC_LAPI_URL", "http://crowdsec:8080").rstrip("/")
BOUNCER_KEY = os.environ.get("CROWDSEC_BOUNCER_KEY", "").strip()
PORT = int(os.environ.get("PORT", "8081"))


def check_banned(ip: str) -> tuple[bool, str]:
    if not BOUNCER_KEY:
        return False, "bouncer_key_unset"
    url = f"{LAPI_URL}/v1/decisions?ip={urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"X-Api-Key": BOUNCER_KEY})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            body = resp.read().decode("utf-8").strip()
            if not body or body == "null":
                return False, "ok"
            decisions = json.loads(body)
            if isinstance(decisions, list) and len(decisions) > 0:
                return True, decisions[0].get("scenario", "banned")
            return False, "ok"
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return False, "lapi_unreachable"


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        client_ip = self.client_address[0]
        banned, state = check_banned(client_ip)
        if banned:
            payload = {"blocked": True, "ip": client_ip, "reason": state}
            self._send_json(403, payload)
            return
        payload = {"blocked": False, "ip": client_ip, "crowdsec_check": state, "message": "Demo target reachable"}
        self._send_json(200, payload)

    def _send_json(self, code: int, data: dict) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[demo-target] {self.client_address[0]} - {fmt % args}", flush=True)


if __name__ == "__main__":
    print(f"[demo-target] listening on 0.0.0.0:{PORT}, LAPI={LAPI_URL}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), DemoHandler).serve_forever()
