from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crowdsec import CrowdSecError, crowdsec_client
from app.db import get_db
from app.models import Device, PolicySetting, RiskEvent, WebhookAudit
from app.security import require_admin

router = APIRouter(prefix="/api", tags=["visibility"])


@router.get("/overview")
async def get_overview(db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    total_devices = db.query(Device).count()
    high_risk_devices = db.query(Device).filter(Device.risk_level.in_(["medium", "critical"])).count()
    pending_events = db.query(RiskEvent).filter(RiskEvent.action_taken.in_(["pending_approval", "would_ban"])).count()
    rejected_webhooks_24h = (
        db.query(WebhookAudit)
        .filter(WebhookAudit.created_at >= since, WebhookAudit.status != "accepted")
        .count()
    )
    policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
    settings = get_settings()

    active_bans = 0
    crowdsec_ok = True
    try:
        active_bans = len(await crowdsec_client.list_decisions())
    except CrowdSecError:
        crowdsec_ok = False

    recent = db.query(RiskEvent).order_by(RiskEvent.created_at.desc()).limit(10).all()
    return {
        "total_devices": total_devices,
        "high_risk_devices": high_risk_devices,
        "pending_events": pending_events,
        "active_bans": active_bans,
        "crowdsec_ok": crowdsec_ok,
        "rejected_webhooks_24h": rejected_webhooks_24h,
        "dry_run": policy.dry_run if policy else settings.default_dry_run,
        "recent_events": [
            {
                "event_id": e.event_id,
                "ip": e.ip,
                "mac": e.mac,
                "score": e.score,
                "risk_level": e.risk_level,
                "action_taken": e.action_taken,
                "resolved_by": e.resolved_by,
                "created_at": e.created_at.isoformat(),
            }
            for e in recent
        ],
    }


@router.get("/devices")
def list_devices(
    risk: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _: dict = Depends(require_admin),
):
    q = db.query(Device)
    if risk in {"low", "medium", "critical"}:
        q = q.filter(Device.risk_level == risk)
    rows = q.order_by(Device.last_score.desc(), Device.last_seen.desc()).all()
    return [
        {
            "mac": d.mac,
            "ip": d.ip,
            "vendor": d.vendor,
            "hostname": d.hostname,
            "last_score": d.last_score,
            "risk_level": d.risk_level,
            "status": d.status,
            "open_ports": d.open_ports or [],
            "last_seen": d.last_seen.isoformat(),
        }
        for d in rows
    ]


@router.get("/events")
def list_events(limit: int = Query(default=50, le=200), db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    rows = db.query(RiskEvent).order_by(RiskEvent.created_at.desc()).limit(limit).all()
    return [
        {
            "event_id": e.event_id,
            "mac": e.mac,
            "ip": e.ip,
            "score": e.score,
            "risk_level": e.risk_level,
            "action_taken": e.action_taken,
            "resolved_by": e.resolved_by,
            "findings": e.findings or [],
            "open_ports": e.open_ports or [],
            "created_at": e.created_at.isoformat(),
        }
        for e in rows
    ]


@router.get("/audit")
def list_audit(limit: int = Query(default=100, le=500), db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    rows = db.query(WebhookAudit).order_by(WebhookAudit.created_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "event_id": a.event_id,
            "source_ip": a.source_ip,
            "status": a.status,
            "reason": a.reason,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows
    ]
