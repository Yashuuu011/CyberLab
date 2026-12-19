"""Target authorization gate enforcing ethical testing boundaries."""

import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import AuthorizedTarget


def normalize_target_host(raw_target: str) -> str:
    """Extract a normalized hostname/IP/CIDR from a raw target or URL."""
    value = raw_target.strip()
    if "://" in value:
        parsed = urlparse(value)
        return (parsed.hostname or "").strip().lower()
    return value.lower().rstrip(".")


def is_target_authorized(db: Session, raw_target: str) -> tuple[bool, str]:
    """Check whether a target matches an active, unexpired entry in authorized_targets."""
    candidate = normalize_target_host(raw_target)
    if not candidate:
        return False, "Empty target host."

    now = datetime.now(timezone.utc)
    entries = db.execute(
        select(AuthorizedTarget).where(AuthorizedTarget.is_active.is_(True))
    ).scalars().all()

    candidate_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        candidate_ip = ipaddress.ip_address(candidate)
    except ValueError:
        candidate_ip = None

    for entry in entries:
        if entry.expires_at is not None:
            exp = entry.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                continue

        allowed = entry.target.strip().lower()
        if candidate == allowed:
            return True, f"Matched authorized target '{entry.target}'"

        # Allow matching against authorized CIDR ranges
        if "/" in allowed and candidate_ip is not None:
            try:
                net = ipaddress.ip_network(allowed, strict=False)
                if candidate_ip in net:
                    return True, f"Matched authorized CIDR '{entry.target}'"
            except ValueError:
                continue

    return False, f"Target '{candidate}' is not in the authorized_targets allowlist."

