import os
import sys
import time
from pathlib import Path

# Allow importing app.* without installing package
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("WEBHOOK_SECRET", "test-secret-key-for-unit-tests-1234567890")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-key-for-unit-tests-1234567890")

from app.policy import evaluate_policy, is_allowlisted
from app.security import compute_webhook_signature, verify_webhook_request
from app.telegram_bot import parse_callback_data


def test_hmac_valid_signature():
    secret = "super-secret"
    body = b'{"event_id":"e1","score":85}'
    ts = str(int(time.time()))
    nonce = "abc123"
    sig = compute_webhook_signature(secret, ts, nonce, body)
    ok, reason, parsed_ts = verify_webhook_request(secret, 300, body, sig, ts, nonce, now_ts=int(ts))
    assert ok is True
    assert reason == "ok"
    assert parsed_ts == int(ts)


def test_hmac_rejects_bad_signature_and_tampered_body():
    secret = "super-secret"
    body = b'{"event_id":"e1","score":85}'
    ts = "1700000000"
    nonce = "nonce1"
    sig = compute_webhook_signature(secret, ts, nonce, body)

    ok, reason, _ = verify_webhook_request(secret, 300, b'{"event_id":"e1","score":10}', sig, ts, nonce, now_ts=1700000000)
    assert ok is False
    assert reason == "invalid_signature"

    ok, reason, _ = verify_webhook_request(secret, 300, body, "sha256=" + "f" * 64, ts, nonce, now_ts=1700000000)
    assert ok is False
    assert reason == "invalid_signature"


def test_hmac_rejects_expired_timestamp():
    secret = "super-secret"
    body = b'{"event_id":"e1"}'
    ts = "1700000000"
    nonce = "nonce2"
    sig = compute_webhook_signature(secret, ts, nonce, body)
    ok, reason, _ = verify_webhook_request(secret, 300, body, sig, ts, nonce, now_ts=1700000400)
    assert ok is False
    assert reason == "expired_timestamp"


def test_allowlist_protects_gateway_cidr_and_mac():
    env_ips = {"127.0.0.1", "192.168.100.1"}
    env_cidrs = ["10.0.0.0/24"]
    db_entries = [("mac", "02:aa:bb:cc:dd:ee")]

    assert is_allowlisted("192.168.100.1", "", env_ips, env_cidrs, db_entries) is True
    assert is_allowlisted("10.0.0.42", "", env_ips, env_cidrs, db_entries) is True
    assert is_allowlisted("192.168.100.99", "02:AA:BB:CC:DD:EE", env_ips, env_cidrs, db_entries) is True
    assert is_allowlisted("192.168.100.55", "02:11:22:33:44:55", env_ips, env_cidrs, db_entries) is False


def test_policy_tiers_and_dry_run():
    assert evaluate_policy(20, False, 40, 70, dry_run=False) == ("low", "logged")
    assert evaluate_policy(55, False, 40, 70, dry_run=False) == ("medium", "pending_approval")
    assert evaluate_policy(85, False, 40, 70, dry_run=True) == ("critical", "would_ban")
    assert evaluate_policy(85, False, 40, 70, dry_run=False) == ("critical", "auto_banned")
    assert evaluate_policy(95, True, 40, 70, dry_run=False) == ("critical", "allowlisted")


def test_telegram_callback_parsing():
    assert parse_callback_data("ban:evt-123") == ("ban", "evt-123")
    assert parse_callback_data("allow:evt-456") == ("allow", "evt-456")
    assert parse_callback_data("ignore:evt-789") == ("ignore", "evt-789")
    assert parse_callback_data("drop:evt-123") is None
    assert parse_callback_data("invalid") is None
