from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./orchestrator.db"

    webhook_secret: str
    webhook_max_skew_seconds: int = 300

    admin_username: str = "admin"
    admin_password: str
    jwt_secret: str
    jwt_expire_minutes: int = 480
    cookie_secure: bool = False

    crowdsec_lapi_url: str = "http://crowdsec:8080"
    crowdsec_machine_id: str = "orchestrator"
    crowdsec_machine_password: str = ""

    enforcement_mode: str = "dry_run"
    gateway_ip: str = ""
    allowlist_ips: str = "127.0.0.1"
    allowlist_cidrs: str = ""
    medium_threshold: int = 40
    critical_threshold: int = 70
    ban_duration: str = "4h"

    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_admin_chat_ids: str = ""

    @property
    def env_allowlist_ips(self) -> set[str]:
        items = {x.strip() for x in self.allowlist_ips.split(",") if x.strip()}
        if self.gateway_ip.strip():
            items.add(self.gateway_ip.strip())
        return items

    @property
    def env_allowlist_cidrs(self) -> list[str]:
        return [x.strip() for x in self.allowlist_cidrs.split(",") if x.strip()]

    @property
    def telegram_allowed_ids(self) -> set[str]:
        return {x.strip() for x in self.telegram_admin_chat_ids.split(",") if x.strip()}

    @property
    def default_dry_run(self) -> bool:
        return self.enforcement_mode.strip().lower() != "active"


@lru_cache
def get_settings() -> Settings:
    return Settings()
