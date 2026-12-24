"""Agent identity: the bearer token is the credential, the X-Sentinel-Agent header is only a claim.

Every token in the catalogue is compared in constant time (no early exit), so timing does not reveal which
agent a guessed token is close to. A token that belongs to one agent but claims another is refused.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from . import access
from .catalog import Catalog


@dataclass(frozen=True)
class Identity:
    agent: str | None  # verified agent id, or None
    claimed: str
    reason: str  # why verification failed ("" when verified)

    @property
    def verified(self) -> bool:
        return self.agent is not None


def bearer(header_value: str | None) -> str:
    value = (header_value or "").strip()
    return value[7:].strip() if value[:7].lower() == "bearer " else ""


def verify(catalog: Catalog, authorization: str | None, claimed: str | None) -> Identity:
    token = bearer(authorization)
    claimed = (claimed or "").strip()
    if not token:
        return Identity(None, claimed, "missing credential")
    match, expired = None, False
    for agent_id, info in catalog.agents().items():
        expected = str((info or {}).get("dev_token", ""))
        # compare_digest on every entry, keep going after a match
        if expected and hmac.compare_digest(token.encode(), expected.encode()) and match is None:
            match = str(agent_id)
        if access.matches(info, token) and match is None:
            match, expired = str(agent_id), access.expired(info)
    if expired:
        return Identity(None, claimed, f"the token of '{match}' has expired")
    if match is None:
        return Identity(None, claimed, "credential not recognised")
    if not claimed:
        return Identity(None, claimed, "no agent claim (X-Sentinel-Agent header missing)")
    if not hmac.compare_digest(match.encode(), claimed.encode()):
        return Identity(None, claimed, f"credential does not belong to the claimed agent '{claimed}'")
    return Identity(match, claimed, "")
