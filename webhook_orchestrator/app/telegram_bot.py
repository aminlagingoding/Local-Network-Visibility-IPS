import asyncio
import html
import logging

import httpx

from app.config import get_settings
from app.crowdsec import CrowdSecError, crowdsec_client
from app.db import SessionLocal
from app.models import AllowlistEntry, Device, PolicySetting, RiskEvent
from app.policy import is_allowlisted

logger = logging.getLogger(__name__)


def _api_url(method: str) -> str:
    return f"https://api.telegram.org/bot{get_settings().telegram_bot_token}/{method}"


def parse_callback_data(data: str) -> tuple[str, str] | None:
    if ":" not in data:
        return None
    action, event_id = data.split(":", 1)
    if action not in {"ban", "allow", "ignore"} or not event_id.strip():
        return None
    return action, event_id.strip()


def format_alert_message(
    event_id: str,
    ip: str,
    mac: str,
    vendor: str,
    score: int,
    risk_level: str,
    action_taken: str,
    open_ports: list,
) -> str:
    ports = ", ".join(str(p.get("port", p)) if isinstance(p, dict) else str(p) for p in open_ports[:10]) or "none"
    return (
        f"<b>[Mini-SOC] {html.escape(risk_level.upper())} Device Alert</b>\n"
        f"IP: <code>{html.escape(ip)}</code>\n"
        f"MAC: <code>{html.escape(mac)}</code> ({html.escape(vendor or 'Unknown')})\n"
        f"Score: <b>{score}/100</b> | Action: <code>{html.escape(action_taken)}</code>\n"
        f"Ports: <code>{html.escape(ports)}</code>\n"
        f"Event: <code>{html.escape(event_id)}</code>"
    )


async def send_risk_alert(
    event_id: str,
    ip: str,
    mac: str,
    vendor: str,
    score: int,
    risk_level: str,
    action_taken: str,
    open_ports: list,
) -> None:
    settings = get_settings()
    if not settings.telegram_enabled or not settings.telegram_bot_token or not settings.telegram_allowed_ids:
        return

    text = format_alert_message(event_id, ip, mac, vendor, score, risk_level, action_taken, open_ports)
    reply_markup = None
    if action_taken in {"pending_approval", "would_ban"}:
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "Ban IP", "callback_data": f"ban:{event_id}"},
                    {"text": "Allowlist", "callback_data": f"allow:{event_id}"},
                    {"text": "Ignore", "callback_data": f"ignore:{event_id}"},
                ]
            ]
        }

    async with httpx.AsyncClient(timeout=10.0) as client:
        for chat_id in settings.telegram_allowed_ids:
            payload: dict = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
            if reply_markup:
                payload["reply_markup"] = reply_markup
            try:
                await client.post(_api_url("sendMessage"), json=payload)
            except httpx.HTTPError as exc:
                logger.warning("Telegram sendMessage failed for %s: %s", chat_id, exc)


async def _handle_callback(callback: dict) -> None:
    settings = get_settings()
    cb_id = callback.get("id", "")
    message = callback.get("message") or {}
    chat_id = str((message.get("chat") or {}).get("id", ""))
    user_id = str((callback.get("from") or {}).get("id", ""))
    username = (callback.get("from") or {}).get("username") or user_id
    parsed = parse_callback_data(callback.get("data", ""))

    async with httpx.AsyncClient(timeout=10.0) as client:
        if chat_id not in settings.telegram_allowed_ids:
            await client.post(
                _api_url("answerCallbackQuery"),
                json={"callback_query_id": cb_id, "text": "Unauthorized chat.", "show_alert": True},
            )
            return
        if not parsed:
            await client.post(
                _api_url("answerCallbackQuery"),
                json={"callback_query_id": cb_id, "text": "Invalid action."},
            )
            return

        action, event_id = parsed
        status_note = await _apply_telegram_action(action, event_id, f"telegram:{username}")

        await client.post(
            _api_url("answerCallbackQuery"),
            json={"callback_query_id": cb_id, "text": status_note[:180]},
        )
        orig_text = message.get("text", "")
        if message.get("message_id"):
            updated = f"{html.escape(orig_text)}\n\n<b>Result:</b> {html.escape(status_note)}"
            await client.post(
                _api_url("editMessageText"),
                json={
                    "chat_id": chat_id,
                    "message_id": message["message_id"],
                    "text": updated,
                    "parse_mode": "HTML",
                },
            )


async def _apply_telegram_action(action: str, event_id: str, actor: str) -> str:
    settings = get_settings()
    db = SessionLocal()
    try:
        event = db.query(RiskEvent).filter(RiskEvent.event_id == event_id).first()
        if not event:
            return "Event not found."
        device = db.query(Device).filter(Device.mac == event.mac).first()
        policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
        db_entries = [(e.entry_type, e.value) for e in db.query(AllowlistEntry).all()]

        if action == "ignore":
            event.action_taken = "ignored"
            event.resolved_by = actor
            if device:
                device.status = "ignored"
            db.commit()
            return f"Ignored by {actor}"

        if action == "allow":
            exists = db.query(AllowlistEntry).filter(AllowlistEntry.value == event.mac).first()
            if not exists:
                db.add(AllowlistEntry(entry_type="mac", value=event.mac, note=f"Added via {actor}"))
            event.action_taken = "allowlisted"
            event.resolved_by = actor
            if device:
                device.status = "allowlisted"
            db.commit()
            return f"Allowlisted MAC {event.mac} by {actor}"

        # action == "ban"
        if is_allowlisted(event.ip, event.mac, settings.env_allowlist_ips, settings.env_allowlist_cidrs, db_entries):
            return f"Blocked: {event.ip} is allowlisted/protected."

        duration = policy.ban_duration if policy else settings.ban_duration
        try:
            await crowdsec_client.add_ban(event.ip, duration, f"Telegram approval by {actor} (score {event.score})")
        except CrowdSecError as exc:
            return f"CrowdSec error: {exc}"

        event.action_taken = "manual_banned"
        event.resolved_by = actor
        if device:
            device.status = "banned"
        db.commit()
        return f"Banned {event.ip} ({duration}) by {actor}"
    finally:
        db.close()


async def telegram_poll_loop(stop_event: asyncio.Event) -> None:
    settings = get_settings()
    if not settings.telegram_enabled or not settings.telegram_bot_token:
        return

    offset = 0
    async with httpx.AsyncClient(timeout=35.0) as client:
        while not stop_event.is_set():
            try:
                resp = await client.get(
                    _api_url("getUpdates"),
                    params={"offset": offset, "timeout": 25, "allowed_updates": '["callback_query"]'},
                )
                if resp.status_code == 200:
                    for upd in resp.json().get("result", []):
                        offset = upd["update_id"] + 1
                        if "callback_query" in upd:
                            await _handle_callback(upd["callback_query"])
                else:
                    await asyncio.sleep(5)
            except httpx.HTTPError:
                await asyncio.sleep(5)
            except Exception as exc:  # keep polling alive after unexpected errors
                logger.exception("Telegram poll error: %s", exc)
                await asyncio.sleep(5)
