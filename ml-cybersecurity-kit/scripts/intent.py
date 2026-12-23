"""Build a containment proposal that a person can approve. Changes nothing."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

from common import KIT, KitError


def protected() -> list[str]:
    path = KIT / "config" / "protected_targets.txt"
    if not path.exists():
        raise KitError(f"{path} is missing. List systems that must never be contained automatically.")
    lines = (line.split("#")[0].strip() for line in path.read_text(encoding="utf-8").splitlines())
    return [line for line in lines if line]


def check_name(target: str) -> str:
    if target.lower() in {p.lower() for p in protected()}:
        raise KitError(f"{target} is on the protected list. Call its owner instead.")
    return target


def check_address(text: str) -> str:
    """Accept one IP address that does not touch a protected range."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise KitError(f"{text!r} is not a single IP address") from None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise KitError(f"{text} is a special address and cannot be blocked safely")
    for entry in protected():
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue        # a name, not a range
        if address in network:
            raise KitError(f"{text} is inside the protected range {entry}")
    return str(address)


def propose(action: str, target: str, evidence: str, rollback: str, hours: float, **details) -> None:
    if not 0 < hours <= 72:
        raise KitError("--hours must be more than 0 and at most 72")
    expires = datetime.now(timezone.utc) + timedelta(hours=hours)
    print(json.dumps({"action": action, "target": target, **details, "evidence": evidence, "approval": None,
                      "expires": expires.strftime("%Y-%m-%dT%H:%M:%SZ"), "rollback": rollback,
                      "mode": "proposal only: nothing was changed"}, indent=2))
