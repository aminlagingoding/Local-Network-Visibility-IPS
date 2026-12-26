import ipaddress
from collections.abc import Iterable


def normalize_mac(mac: str | None) -> str:
    return (mac or "").strip().lower()


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def is_allowlisted(
    ip: str,
    mac: str | None,
    env_ips: set[str],
    env_cidrs: Iterable[str],
    db_entries: Iterable[tuple[str, str]],
) -> bool:
    """Return True if IP/MAC matches env allowlists, gateway, or DB allowlist entries."""
    target_mac = normalize_mac(mac)
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False

    if ip.strip() in env_ips:
        return True

    for cidr in env_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr.strip(), strict=False):
                return True
        except ValueError:
            continue

    for entry_type, value in db_entries:
        val = value.strip()
        if entry_type == "ip" and ip.strip() == val:
            return True
        if entry_type == "mac" and target_mac and target_mac == normalize_mac(val):
            return True
        if entry_type == "cidr":
            try:
                if addr in ipaddress.ip_network(val, strict=False):
                    return True
            except ValueError:
                continue

    return False


def evaluate_policy(
    score: int,
    allowlisted: bool,
    medium_threshold: int,
    critical_threshold: int,
    dry_run: bool,
) -> tuple[str, str]:
    """Return (risk_level, action_taken)."""
    if score >= critical_threshold:
        risk_level = "critical"
    elif score >= medium_threshold:
        risk_level = "medium"
    else:
        risk_level = "low"

    if allowlisted:
        return risk_level, "allowlisted"
    if risk_level == "critical":
        return risk_level, "would_ban" if dry_run else "auto_banned"
    if risk_level == "medium":
        return risk_level, "pending_approval"
    return risk_level, "logged"
