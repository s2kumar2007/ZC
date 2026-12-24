"""Runtime configuration, read only from environment variables (broker contract, section 8).

Nothing about the sandbox (URLs, tokens, ids) is hard-coded: every value has an environment variable, and the
defaults below only describe a local development layout.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    upstream_url: str = field(default_factory=lambda: _env("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp"))
    # one file naming several stdio or HTTP tool servers (see upstreams.py); replaces upstream_url when set
    servers_file: str = field(default_factory=lambda: _env("DWARPAL_SERVERS"))
    approver_url: str = field(default_factory=lambda: _env(
        "SENTINEL_APPROVER_URL", "" if _env("DWARPAL_SERVERS") else "http://127.0.0.1:8102/approve"))
    catalog_dir: str = field(default_factory=lambda: _env("SENTINEL_CATALOG_DIR"))
    home: str = ""  # a directory made by `dwarpal init`: turns on saved state and the built-in approvals
    approvers_file: str = ""  # who may sign in to the dashboard; empty: the older DWARPAL_DASHBOARD_TOKEN check
    approval_wait: float = field(default_factory=lambda: float(_env("DWARPAL_APPROVAL_WAIT", "45")))
    approval_keep: float = field(default_factory=lambda: float(_env("DWARPAL_APPROVAL_KEEP", "900")))
    alert_webhook: str = field(default_factory=lambda: _env("DWARPAL_ALERT_WEBHOOK"))
    public_url: str = field(default_factory=lambda: _env(
        "DWARPAL_PUBLIC_URL", f"http://127.0.0.1:{_env('SENTINEL_BROKER_PORT', '8200')}").rstrip("/"))
    host: str = field(default_factory=lambda: _env("SENTINEL_BROKER_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(_env("SENTINEL_BROKER_PORT", "8200")))
    policy_path: str = field(
        default_factory=lambda: _env("DWARPAL_POLICY", str(REPO_ROOT / "policies" / "dwarpal.yaml"))
    )
    audit_log: str = field(default_factory=lambda: _env("DWARPAL_AUDIT_LOG", str(Path("audit") / "audit.jsonl")))
    audit_key: str = field(default_factory=lambda: _env("DWARPAL_AUDIT_KEY"))
    audit_fsync: bool = field(default_factory=lambda: _flag("DWARPAL_AUDIT_FSYNC", True))
    dashboard: bool = field(default_factory=lambda: _flag("DWARPAL_DASHBOARD", True))
    metrics: bool = field(default_factory=lambda: _flag("DWARPAL_METRICS", True))
    approver_timeout: float = field(default_factory=lambda: float(_env("DWARPAL_APPROVER_TIMEOUT", "25")))
    decide_budget: float = field(default_factory=lambda: float(_env("DWARPAL_DECIDE_BUDGET", "8")))
    # seconds between re-reads of the upstream tool list to detect changed definitions (0: only on tools/list)
    tool_recheck: float = field(default_factory=lambda: float(_env("DWARPAL_TOOL_RECHECK", "30")))

    @classmethod
    def from_home(cls, home: str | os.PathLike) -> Settings:
        """Settings for a directory made by `dwarpal init`. It names every file, so the matching file variables
        are ignored; the rest (host, port, approver, timeouts) still come from the environment."""
        home = Path(home).resolve()
        if not (home / "servers.yaml").is_file():
            raise RuntimeError(f"{home} has no servers.yaml: create it with `dwarpal init {home} --from mcp.json`")
        return cls(
            servers_file=str(home / "servers.yaml"), catalog_dir=str(home / "catalog"),
            policy_path=str(home / "policy.yaml"), audit_log=str(home / "audit" / "audit.jsonl"),
            audit_key=str(home / "signing.key"), approver_url=_env("SENTINEL_APPROVER_URL"),
            home=str(home), approvers_file=str(home / "approvers.yaml"),
            # metrics name agents and tools: in a home they are only served to a caller with a token
            metrics=_flag("DWARPAL_METRICS", True) and bool(_env("DWARPAL_METRICS_TOKEN")),
        )

    def broker_token(self) -> str:
        """The broker credential: $SENTINEL_BROKER_TOKEN, or a file named by $SENTINEL_BROKER_TOKEN_FILE."""
        token = _env("SENTINEL_BROKER_TOKEN")
        if token:
            return token.strip()
        path = _env("SENTINEL_BROKER_TOKEN_FILE")
        if path and Path(path).is_file():
            return Path(path).read_text().strip()
        raise RuntimeError("set SENTINEL_BROKER_TOKEN (or SENTINEL_BROKER_TOKEN_FILE) to the broker credential")

    def key_path(self) -> str:
        if self.audit_key:
            return self.audit_key
        # Not named audit.jsonl.<x>: sidecars of the log travel with it, the private key must not.
        return str(Path(self.audit_log).parent / "dwarpal-signing.key")
