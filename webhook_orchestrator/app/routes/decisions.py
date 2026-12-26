from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crowdsec import CrowdSecError, crowdsec_client
from app.db import get_db
from app.models import AllowlistEntry, Device, PolicySetting
from app.policy import is_allowlisted, is_valid_ip, normalize_mac
from app.security import require_admin

router = APIRouter(prefix="/api/decisions", tags=["decisions"])


class BanRequest(BaseModel):
    ip: str
    mac: str = ""
    duration: str | None = Field(default=None, max_length=16)
    reason: str = Field(default="Manual ban from Mini-SOC dashboard", max_length=200)


@router.get("")
async def list_decisions(_: dict = Depends(require_admin)):
    try:
        items = await crowdsec_client.list_decisions()
        return {"ok": True, "decisions": items}
    except CrowdSecError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("/ban")
async def manual_ban(
    body: BanRequest,
    db: Session = Depends(get_db),
    user: dict = Depends(require_admin),
):
    ip = body.ip.strip()
    if not is_valid_ip(ip):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid IP address")

    settings = get_settings()
    db_entries = [(e.entry_type, e.value) for e in db.query(AllowlistEntry).all()]
    if is_allowlisted(ip, body.mac, settings.env_allowlist_ips, settings.env_allowlist_cidrs, db_entries):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target {ip} is protected by allowlist/gateway policy",
        )

    policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
    duration = (body.duration or (policy.ban_duration if policy else settings.ban_duration)).strip()

    try:
        result = await crowdsec_client.add_ban(ip, duration, f"{body.reason} (by {user['sub']})")
    except CrowdSecError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    mac = normalize_mac(body.mac)
    device = (
        db.query(Device).filter(Device.mac == mac).first()
        if mac
        else db.query(Device).filter(Device.ip == ip).first()
    )
    if device:
        device.status = "banned"
        db.commit()

    return {"ok": True, "ip": ip, "duration": duration, "crowdsec": result}


@router.delete("/{decision_id}")
async def unban(decision_id: int, _: dict = Depends(require_admin)):
    try:
        await crowdsec_client.delete_decision(decision_id)
    except CrowdSecError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return {"ok": True, "deleted_id": decision_id}
