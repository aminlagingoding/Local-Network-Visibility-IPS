from datetime import datetime, timezone
import httpx

from app.config import get_settings


class CrowdSecError(RuntimeError):
    pass


class CrowdSecClient:
    def __init__(self) -> None:
        self._token: str | None = None

    def _base_url(self) -> str:
        return get_settings().crowdsec_lapi_url.rstrip("/")

    async def _login(self, client: httpx.AsyncClient) -> str:
        settings = get_settings()
        if not settings.crowdsec_machine_password:
            raise CrowdSecError("CROWDSEC_MACHINE_PASSWORD is not configured")
        try:
            resp = await client.post(
                f"{self._base_url()}/v1/watchers/login",
                json={
                    "machine_id": settings.crowdsec_machine_id,
                    "password": settings.crowdsec_machine_password,
                },
            )
        except httpx.HTTPError as exc:
            raise CrowdSecError(f"CrowdSec unreachable: {exc}") from exc
        if resp.status_code >= 400:
            raise CrowdSecError(f"CrowdSec login failed: HTTP {resp.status_code}")
        token = resp.json().get("token")
        if not token:
            raise CrowdSecError("CrowdSec login response missing token")
        self._token = token
        return token

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        async with httpx.AsyncClient(timeout=5.0) as client:
            token = self._token or await self._login(client)
            headers = kwargs.pop("headers", {})
            headers["Authorization"] = f"Bearer {token}"
            try:
                resp = await client.request(method, f"{self._base_url()}{path}", headers=headers, **kwargs)
                if resp.status_code == 401:
                    token = await self._login(client)
                    headers["Authorization"] = f"Bearer {token}"
                    resp = await client.request(method, f"{self._base_url()}{path}", headers=headers, **kwargs)
            except httpx.HTTPError as exc:
                raise CrowdSecError(f"CrowdSec unreachable: {exc}") from exc
            return resp

    async def list_decisions(self) -> list[dict]:
        resp = await self._request("GET", "/v1/decisions")
        if resp.status_code >= 400:
            raise CrowdSecError(f"CrowdSec list decisions failed: HTTP {resp.status_code}")
        data = resp.json()
        return data if isinstance(data, list) else []

    async def add_ban(self, ip: str, duration: str, reason: str) -> dict:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        scenario = "custom/port_risk_audit"
        payload = [
            {
                "scenario": scenario,
                "scenario_hash": "",
                "scenario_version": "",
                "message": reason,
                "events_count": 1,
                "start_at": now,
                "stop_at": now,
                "capacity": 0,
                "leakspeed": "0s",
                "simulated": False,
                "source": {"scope": "Ip", "value": ip},
                "events": [],
                "decisions": [
                    {
                        "origin": "orchestrator",
                        "type": "ban",
                        "scope": "Ip",
                        "value": ip,
                        "duration": duration,
                        "scenario": scenario,
                    }
                ],
            }
        ]
        resp = await self._request("POST", "/v1/alerts", json=payload)
        if resp.status_code >= 400:
            raise CrowdSecError(f"CrowdSec ban failed: HTTP {resp.status_code} {resp.text[:200]}")
        return {"ok": True, "ids": resp.json()}

    async def delete_decision(self, decision_id: int) -> None:
        resp = await self._request("DELETE", f"/v1/decisions/{decision_id}")
        if resp.status_code >= 400:
            raise CrowdSecError(f"CrowdSec unban failed: HTTP {resp.status_code}")

    async def delete_decision_by_ip(self, ip: str) -> None:
        resp = await self._request("DELETE", "/v1/decisions", params={"ip": ip})
        if resp.status_code >= 400:
            raise CrowdSecError(f"CrowdSec unban IP failed: HTTP {resp.status_code}")


crowdsec_client = CrowdSecClient()
