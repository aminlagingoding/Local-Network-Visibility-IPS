import hashlib
import hmac
import time
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status

from app.config import get_settings

SESSION_COOKIE = "soc_session"
_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def create_access_token(username: str, role: str) -> str:
    settings = get_settings()
    exp = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {"sub": username, "role": role, "exp": exp}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])


def require_admin(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = decode_access_token(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session") from exc
    if not payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session payload")
    return payload


def compute_webhook_signature(secret: str, timestamp: str, nonce: str, raw_body: bytes) -> str:
    message = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_request(
    secret: str,
    max_skew_seconds: int,
    raw_body: bytes,
    signature_header: str | None,
    timestamp_header: str | None,
    nonce_header: str | None,
    now_ts: int | None = None,
) -> tuple[bool, str, int | None]:
    if not signature_header or not timestamp_header or not nonce_header:
        return False, "invalid_signature", None

    nonce = nonce_header.strip()
    ts_str = timestamp_header.strip()
    if not nonce or len(nonce) > 128:
        return False, "invalid_signature", None

    expected = compute_webhook_signature(secret, ts_str, nonce, raw_body)
    if not hmac.compare_digest(expected, signature_header.strip()):
        return False, "invalid_signature", None

    try:
        ts = int(ts_str)
    except ValueError:
        return False, "expired_timestamp", None

    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts) > max_skew_seconds:
        return False, "expired_timestamp", ts

    return True, "ok", ts
