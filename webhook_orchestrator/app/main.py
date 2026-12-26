import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.db import Base, SessionLocal, engine
from app.models import AllowlistEntry, PolicySetting, User
from app.routes import auth, decisions, devices, settings as settings_routes, webhooks
from app.security import hash_password
from app.telegram_bot import telegram_poll_loop


def _seed_defaults() -> None:
    cfg = get_settings()
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == cfg.admin_username).first():
            db.add(
                User(
                    username=cfg.admin_username,
                    password_hash=hash_password(cfg.admin_password),
                    role="admin",
                )
            )
        if not db.query(PolicySetting).filter(PolicySetting.id == 1).first():
            db.add(
                PolicySetting(
                    id=1,
                    medium_threshold=cfg.medium_threshold,
                    critical_threshold=cfg.critical_threshold,
                    dry_run=cfg.default_dry_run,
                    ban_duration=cfg.ban_duration,
                )
            )
        for ip in cfg.env_allowlist_ips:
            if not db.query(AllowlistEntry).filter(AllowlistEntry.value == ip).first():
                db.add(AllowlistEntry(entry_type="ip", value=ip, note="Protected via env", protected=True))
        for cidr in cfg.env_allowlist_cidrs:
            if not db.query(AllowlistEntry).filter(AllowlistEntry.value == cidr).first():
                db.add(AllowlistEntry(entry_type="cidr", value=cidr, note="Protected via env", protected=True))
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    _seed_defaults()
    stop_event = asyncio.Event()
    poll_task = asyncio.create_task(telegram_poll_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        poll_task.cancel()


app = FastAPI(title="Local Network Visibility & Active Defense Orchestrator", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(webhooks.router)
app.include_router(devices.router)
app.include_router(decisions.router)
app.include_router(settings_routes.router)


@app.get("/health")
def health():
    return {"status": "ok"}
