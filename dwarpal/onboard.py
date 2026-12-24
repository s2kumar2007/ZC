"""`dwarpal init`: connect to the user's own MCP servers and write a working, conservative starting point.

The classification is a guess for a human to review. A tool is only treated as a read when its name says so and
its annotations do not disagree: annotations are the server's own claim, so they can make a tool stricter, never
looser. Reads are allowed; everything else needs a human approval until the policy is edited.
"""

from __future__ import annotations

import asyncio
import re
import shlex
import shutil
from pathlib import Path

import yaml

from . import access
from .config import Settings
from .upstreams import SEP, Router, ServersError, load_servers

READ = {"get", "list", "read", "search", "find", "describe", "show", "view", "query", "count", "lookup", "stat",
        "status", "info", "tree", "diff", "log", "check", "directory"}
WRITE = {"create", "update", "delete", "write", "edit", "set", "add", "remove", "move", "rename", "insert", "drop",
         "execute", "exec", "run", "merge", "close", "assign", "put", "patch", "approve", "attach", "commit", "reset",
         "checkout", "kill", "install", "deploy", "pay", "transfer", "refund", "cancel", "enable", "disable", "mark",
         "sql", "import", "restore", "grant", "revoke"}
EGRESS = {"send", "post", "publish", "fetch", "email", "mail", "message", "reply", "comment", "share", "upload",
          "push", "notify", "invite", "tweet", "webhook", "request", "browse", "navigate", "download", "forward"}
URL_ARGS = {"url", "uri", "endpoint", "href", "webhook"}
EMAIL_ARGS = {"to", "cc", "bcc", "recipient", "recipients", "email"}


def words(name: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return {w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w}


def classify(tool) -> tuple[str, dict]:
    """(action, policy entry) for one tool: action is read, write or egress."""
    found = words(tool.name.split(SEP, 1)[-1])
    notes = tool.annotations
    args = list((tool.input_schema or {}).get("properties") or {})
    urls = [a for a in args if a.lower() in URL_ARGS]
    mails = [a for a in args if a.lower() in EMAIL_ARGS]
    if urls:
        return "egress", {"dest_args": urls, "content_args": args, "dest_kind": "url"}
    if found & EGRESS or (mails and not found & READ):
        if mails:
            return "egress", {"dest_args": mails, "dest_kind": "email"}
        return "egress", {"content_args": args, "dest_kind": "external_channel"}
    denies_read = notes is not None and (notes.read_only_hint is False or notes.destructive_hint is True)
    if found & READ and not found & WRITE and not denies_read:
        return "read", {}
    return "write", {"high_risk": True} if notes is not None and notes.destructive_hint else {}


def build_config(
    by_server: dict[str, list], agent: str, credential: dict, domains: list[str], mode: str = "enforce"
) -> dict[str, dict]:
    tools, resources, egress, semantics = {}, {}, {}, {}
    allow, step_up = [], []
    for server, listed in by_server.items():
        resources[f"{server}.data"] = {
            "classification": "Internal", "owner": server, "contains_external_content": True}
        for tool in listed:
            action, extra = classify(tool)
            resource = f"{server}.data"
            if action == "egress":
                resource = f"{server}.out"
                egress[resource] = {"description": f"data leaving through {server}"}
            tools[tool.name] = {"action": action, "resource": resource}
            if extra:
                semantics[tool.name] = extra
            (allow if action == "read" else step_up).append(tool.name)
    return {
        "tools": tools,
        "resources": {"resources": resources, "egress": egress},
        "agents": {agent: {"name": agent, **credential}},
        "policy": {
            "mode": mode,
            "defaults": {"corporate_domains": domains},
            "seal": {
                "classes": {"card": "always", "secret": "always", "gov_id": "always", "iban": "exposed"},
                "sinks": {c: {"*": "deny"} for c in ("card", "secret", "gov_id", "iban")},
            },
            "tools": semantics,
            "agents": {agent: {"max_class": "Internal", "allow": allow, "step_up": step_up}},
        },
    }


HEADERS = {
    "catalog/tools.yaml": "What each tool does and which resource it touches. Guessed from tool names: review it.\n"
                          "action: read | write | egress (data can leave)",
    "catalog/resources.yaml": "How sensitive each server's data is: Public | Internal | Confidential | Restricted.\n"
                              "Raising a class here needs a matching max_class for the agent in policy.yaml.",
    "policy.yaml": "mode: enforce, or watch to record what would be stopped without stopping it.\n"
                   "allow: runs straight away. step_up: waits for a human to approve it in the dashboard.\n"
                   "Move a tool from step_up to allow once you trust it. Reloaded when saved. Reference: docs/policy.md",
}


def _write(path: Path, data: dict) -> None:
    header = HEADERS.get(f"{path.parent.name}/{path.name}" if path.parent.name == "catalog" else path.name, "")
    text = "".join(f"# {line}\n" for line in header.splitlines())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600)
    path.write_text(text + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110), encoding="utf-8")


async def discover(specs: list, timeout: float) -> tuple[dict[str, list], dict[str, str]]:
    router = Router(specs)
    await router.start(timeout)
    try:
        return await router.tools_by_server(), dict(router.failed)
    finally:
        await router.stop()


def init(
    directory: str, source: str, agent: str, domains: list[str], timeout: float = 60.0, approver: str = "admin",
    watch: bool = False, days: int = 90,
) -> int:
    import sys

    home = Path(directory)
    if home.exists() and (not home.is_dir() or any(home.iterdir())):
        print(f"INIT FAILED: {home} already exists and is not empty", file=sys.stderr)
        return 2
    if not (access.NAME.match(agent) and access.NAME.match(approver)):
        print("INIT FAILED: names use lower-case letters, digits, '-' and '_'", file=sys.stderr)
        return 2
    try:
        specs = load_servers(source)
        by_server, failed = asyncio.run(discover(specs, timeout))
    except (ServersError, RuntimeError) as e:
        print(f"INIT FAILED: {e}", file=sys.stderr)
        return 2
    if failed:  # a half-made catalogue would silently deny every tool of the missing server
        for name, why in failed.items():
            print(f"INIT FAILED: server '{name}': {why}", file=sys.stderr)
        return 2

    address = Settings().public_url
    token, credential = access.new_entry(days)
    config = build_config(by_server, agent, credential, domains, "watch" if watch else "enforce")
    home.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    (home / "servers.yaml").touch(mode=0o600)
    shutil.copyfile(source, home / "servers.yaml")
    for name in ("tools", "resources"):
        _write(home / "catalog" / f"{name}.yaml", config[name])
    access.save(home / "catalog" / "agents.yaml", config["agents"])
    approver_token = access.add(home / "approvers.yaml", approver, days)
    _write(home / "policy.yaml", config["policy"])
    (home / ".gitignore").write_text("*\n", encoding="utf-8")  # it holds credentials: never commit it

    for server, listed in by_server.items():
        print(f"\n{server}: {len(listed)} tools")
        for tool in listed:
            action = config["tools"][tool.name]["action"]
            print(f"  {'allow   ' if action == 'read' else 'approval'}  {action:7} {tool.name}")
            if len(tool.name) > 64:
                print("            this name is over 64 characters; some model APIs reject it")
    print(f"\nWrote {home}. Review catalog/tools.yaml and policy.yaml, then run:\n"
          f"  dwarpal serve --home {shlex.quote(str(home))}\n\n"
          f"Point the agent's MCP client at {address}/mcp with these headers:\n"
          f"  Authorization: Bearer {token}\n"
          f"  X-Sentinel-Agent: {agent}\n"
          f"Apps that support OAuth need only that address: they open a page where you sign in as an approver.\n\n"
          f"Sign in at {address}/dashboard to approve calls, as '{approver}' with this token:\n"
          f"  {approver_token}\n"
          f"Never give the approver token to an agent: it could then approve itself.\n\n"
          f"Save both now, they are not stored and cannot be shown again."
          + (f" They expire in {days} days." if days else ""))
    if watch:
        print("WATCH MODE: nothing is blocked until policy.yaml says mode: enforce.")
    return 0
