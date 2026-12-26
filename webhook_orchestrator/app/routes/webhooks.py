from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crowdsec import CrowdSecError, crowdsec_client
from app.db import get_db
from app.models import AllowlistEntry, Device, PolicySetting, RiskEvent, UsedNonce, WebhookAudit
from app.policy import evaluate_policy, is_allowlisted, is_valid_ip, normalize_mac
from app.security import verify_webhook_request
from app.telegram_bot import send_risk_alert

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])


class PortFinding(BaseModel):
    port: int
    protocol: str = "tcp"
    service: str = ""
    version: str = ""
    weight: int = 0


class NetAlertXWebhookPayload(BaseModel):
    event_id: str = Field(min_length=1, max_length=128)
    mac: str = Field(min_length=1, max_length=32)
    ip: str = Field(min_length=1, max_length=64)
    vendor: str = "Unknown"
    hostname: str = ""
    open_ports: list[PortFinding] = Field(default_factory=list)
    score: int = Field(ge=0, le=100)
    findings: list[str] = Field(default_factory=list)


def _record_audit(db: Session, status_code: str, source_ip: str, event_id: str = "", reason: str = "") -> None:
    db.add(WebhookAudit(event_id=event_id, source_ip=source_ip, status=status_code, reason=reason))
    db.commit()


@router.post("/netalertx")
async def receive_netalertx_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    raw_body = await request.body()
    source_ip = request.client.host if request.client else ""

    sig = request.headers.get("X-Webhook-Signature")
    ts_header = request.headers.get("X-Timestamp")
    nonce_header = request.headers.get("X-Nonce")

    ok, err_code, ts_val = verify_webhook_request(
        secret=settings.webhook_secret,
        max_skew_seconds=settings.webhook_max_skew_seconds,
        raw_body=raw_body,
        signature_header=sig,
        timestamp_header=ts_header,
        nonce_header=nonce_header,
    )
    if not ok:
        _record_audit(db, err_code, source_ip, reason=f"Rejected webhook: {err_code}")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=err_code)

    now = datetime.now(timezone.utc)
    # Prune expired nonces opportunistically
    db.query(UsedNonce).filter(UsedNonce.expires_at < now).delete()
    nonce = (nonce_header or "").strip()
    expires_at = datetime.fromtimestamp((ts_val or int(now.timestamp())) + settings.webhook_max_skew_seconds, tz=timezone.utc)
    db.add(UsedNonce(nonce=nonce, expires_at=expires_at))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        _record_audit(db, "replayed_nonce", source_ip, reason=f"Nonce already used: {nonce}")
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="replayed_nonce")

    try:
        payload = NetAlertXWebhookPayload.model_validate_json(raw_body)
    except ValidationError as exc:
        _record_audit(db, "bad_payload", source_ip, reason=str(exc)[:300])
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid payload")

    if not is_valid_ip(payload.ip):
        _record_audit(db, "bad_payload", source_ip, payload.event_id, reason=f"Invalid IP: {payload.ip}")
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid IP address")

    existing = db.query(RiskEvent).filter(RiskEvent.event_id == payload.event_id).first()
    if existing:
        _record_audit(db, "duplicate", source_ip, payload.event_id, reason="Duplicate event_id ignored")
        return {"status": "duplicate", "event_id": payload.event_id, "action_taken": existing.action_taken}

    policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
    medium_th = policy.medium_threshold if policy else settings.medium_threshold
    critical_th = policy.critical_threshold if policy else settings.critical_threshold
    dry_run = policy.dry_run if policy else settings.default_dry_run
    ban_duration = policy.ban_duration if policy else settings.ban_duration

    mac = normalize_mac(payload.mac)
    db_entries = [(e.entry_type, e.value) for e in db.query(AllowlistEntry).all()]
    allowlisted = is_allowlisted(payload.ip, mac, settings.env_allowlist_ips, settings.env_allowlist_cidrs, db_entries)
    risk_level, action = evaluate_policy(payload.score, allowlisted, medium_th, critical_th, dry_run)

    audit_reason = action
    if action == "auto_banned":
        try:
            await crowdsec_client.add_ban(
                payload.ip,
                ban_duration,
                f"Auto-ban by NetAlertX risk audit (score {payload.score})",
            )
        except CrowdSecError as exc:
            action = "ban_failed"
            audit_reason = f"CrowdSec error: {exc}"

    ports_data = [p.model_dump() for p in payload.open_ports]
    event = RiskEvent(
        event_id=payload.event_id,
        mac=mac,
        ip=payload.ip.strip(),
        score=payload.score,
        risk_level=risk_level,
        action_taken=action,
        findings=payload.findings,
        open_ports=ports_data,
    )
    db.add(event)

    device = db.query(Device).filter(Device.mac == mac).first()
    device_status = "banned" if action == "auto_banned" else action
    if device:
        device.ip = payload.ip.strip()
        device.vendor = payload.vendor
        device.hostname = payload.hostname
        device.last_score = payload.score
        device.risk_level = risk_level
        device.status = device_status
        device.open_ports = ports_data
        device.last_seen = now
    else:
        db.add(
            Device(
                mac=mac,
                ip=payload.ip.strip(),
                vendor=payload.vendor,
                hostname=payload.hostname,
                last_score=payload.score,
                risk_level=risk_level,
                status=device_status,
                open_ports=ports_data,
                last_seen=now,
            )
        )

    db.add(WebhookAudit(event_id=payload.event_id, source_ip=source_ip, status="accepted", reason=audit_reason))
    db.commit()

    if action in {"pending_approval", "would_ban", "auto_banned", "ban_failed"}:
        background_tasks.add_task(
            send_risk_alert,
            payload.event_id,
            payload.ip.strip(),
            mac,
            payload.vendor,
            payload.score,
            risk_level,
            action,
            ports_data,
        )

    return {
        "status": "accepted",
        "event_id": payload.event_id,
        "risk_level": risk_level,
        "action_taken": action,
    }
