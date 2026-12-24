"""Agent and approver credentials: random tokens, stored only as SHA-256 digests, each with an expiry date.

A token has 256 random bits, so a plain digest is enough: there is nothing to guess offline. Agents live in
catalog/agents.yaml and approvers in approvers.yaml. They are separate on purpose: an agent's token never opens the
dashboard, so an agent cannot approve its own calls.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import tempfile
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import yaml

NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
HEADERS = {
    "agents.yaml": "One entry per agent. Only a digest of each token is stored. Manage with: dwarpal agent",
    "approvers.yaml": "People who may sign in to the dashboard and approve calls. Manage with: dwarpal approver",
}


class AccessError(ValueError):
    pass


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def expired(entry: dict) -> bool:
    """True after the expiry date (UTC), and for a date that cannot be read. No date: never expires."""
    value = entry.get("expires")
    if value is None:
        return False
    try:
        day = value if isinstance(value, date) and not isinstance(value, datetime) else date.fromisoformat(str(value))
    except ValueError:
        return True
    return datetime.now(UTC).date() > day


def matches(entry: object, token: str) -> bool:
    stored = str(entry.get("token_sha256") or "") if isinstance(entry, dict) else ""
    return bool(stored) and hmac.compare_digest(stored.encode(), digest(token).encode())


def new_entry(days: int) -> tuple[str, dict]:
    """(the token to hand over once, the entry to store). days=0: no expiry."""
    token = secrets.token_urlsafe(32)
    entry: dict = {"token_sha256": digest(token)}
    if days:
        entry["expires"] = (datetime.now(UTC).date() + timedelta(days=days)).isoformat()
    return token, entry


def load(path: str | os.PathLike) -> dict:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise AccessError(f"cannot read {path}: {e}") from e
    if not isinstance(data, dict):
        raise AccessError(f"{path} must be a mapping of names")
    return data


def save(path: str | os.PathLike, data: dict) -> None:
    """Replace the file in one step, so the running broker never reads half of it. Readable by the owner only."""
    path = Path(path)
    header = f"# {HEADERS[path.name]}\n" if path.name in HEADERS else ""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # mkstemp creates it with mode 0600
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    os.replace(tmp, path)


def add(path: str | os.PathLike, name: str, days: int, replace: bool = False) -> str:
    if not NAME.match(name):
        raise AccessError(f"'{name}': use lower-case letters, digits, '-' and '_'")
    data = load(path) if Path(path).exists() else {}
    if (name in data) != replace:
        raise AccessError(f"'{name}' {'does not exist' if replace else 'already exists (use rotate)'}")
    token, entry = new_entry(days)
    kept = {k: v for k, v in (data.get(name) or {}).items() if k not in ("dev_token", "token_sha256", "expires")}
    data[name] = {**(kept or {"name": name}), **entry}
    save(path, data)
    return token


def revoke(path: str | os.PathLike, name: str) -> None:
    data = load(path)
    if name not in data:
        raise AccessError(f"'{name}' does not exist")
    del data[name]
    save(path, data)


def who(path: str | os.PathLike, token: str) -> str | None:
    """The name an unexpired token belongs to."""
    found = None
    for name, entry in load(path).items():
        if matches(entry, token) and found is None:
            found = None if expired(entry) else str(name)
    return found
