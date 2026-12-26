import ipaddress
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.models import AllowlistEntry, PolicySetting
from app.policy import is_valid_ip, normalize_mac
from app.security import require_admin

router = APIRouter(prefix="/api", tags=["settings"])


class PolicyUpdate(BaseModel):
    medium_threshold: int = Field(ge=1, le=99)
    critical_threshold: int = Field(ge=2, le=100)
    dry_run: bool
    ban_duration: str = Field(min_length=2, max_length=16)


class AllowlistCreate(BaseModel):
    entry_type: str = Field(pattern="^(ip|cidr|mac)$")
    value: str = Field(min_length=1, max_length=64)
    note: str = Field(default="", max_length=255)


@router.get("/settings")
def get_policy_settings(db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    settings = get_settings()
    policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
    if not policy:
        return {
            "medium_threshold": settings.medium_threshold,
            "critical_threshold": settings.critical_threshold,
            "dry_run": settings.default_dry_run,
            "ban_duration": settings.ban_duration,
            "env_protected_ips": sorted(settings.env_allowlist_ips),
            "env_protected_cidrs": settings.env_allowlist_cidrs,
        }
    return {
        "medium_threshold": policy.medium_threshold,
        "critical_threshold": policy.critical_threshold,
        "dry_run": policy.dry_run,
        "ban_duration": policy.ban_duration,
        "env_protected_ips": sorted(settings.env_allowlist_ips),
        "env_protected_cidrs": settings.env_allowlist_cidrs,
    }


@router.put("/settings")
def update_policy_settings(body: PolicyUpdate, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    if body.medium_threshold >= body.critical_threshold:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="medium_threshold must be lower than critical_threshold",
        )
    policy = db.query(PolicySetting).filter(PolicySetting.id == 1).first()
    if not policy:
        policy = PolicySetting(id=1)
        db.add(policy)
    policy.medium_threshold = body.medium_threshold
    policy.critical_threshold = body.critical_threshold
    policy.dry_run = body.dry_run
    policy.ban_duration = body.ban_duration.strip()
    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {
        "ok": True,
        "medium_threshold": policy.medium_threshold,
        "critical_threshold": policy.critical_threshold,
        "dry_run": policy.dry_run,
        "ban_duration": policy.ban_duration,
    }


@router.get("/allowlist")
def list_allowlist(db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    rows = db.query(AllowlistEntry).order_by(AllowlistEntry.protected.desc(), AllowlistEntry.value.asc()).all()
    return [
        {
            "id": r.id,
            "entry_type": r.entry_type,
            "value": r.value,
            "note": r.note,
            "protected": r.protected,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/allowlist")
def add_allowlist(body: AllowlistCreate, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    val = body.value.strip()
    if body.entry_type == "ip" and not is_valid_ip(val):
        raise HTTPException(status_code=422, detail="Invalid IP address")
    if body.entry_type == "cidr":
        try:
            ipaddress.ip_network(val, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid CIDR") from exc
    if body.entry_type == "mac":
        val = normalize_mac(val)

    existing = db.query(AllowlistEntry).filter(AllowlistEntry.value == val).first()
    if existing:
        raise HTTPException(status_code=409, detail="Entry already exists")

    entry = AllowlistEntry(entry_type=body.entry_type, value=val, note=body.note.strip(), protected=False)
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "entry_type": entry.entry_type, "value": entry.value, "note": entry.note}


@router.delete("/allowlist/{entry_id}")
def delete_allowlist(entry_id: int, db: Session = Depends(get_db), _: dict = Depends(require_admin)):
    entry = db.query(AllowlistEntry).filter(AllowlistEntry.id == entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")
    if entry.protected:
        raise HTTPException(status_code=403, detail="Protected gateway/admin entry cannot be removed")
    db.delete(entry)
    db.commit()
    return {"ok": True}
