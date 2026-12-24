"""Several upstream MCP servers behind one broker, over stdio or streamable HTTP.

Servers are declared in one file, in the same `mcpServers` format MCP clients already use (JSON or YAML):

    mcpServers:
      files:  { command: npx, args: [-y, "@modelcontextprotocol/server-filesystem", /srv/shared] }
      github: { url: https://example.com/mcp, headers: { Authorization: "Bearer ${GITHUB_TOKEN}" } }

`${NAME}` is read from the broker's environment, so credentials need not be written to the file. Agents see every
tool as `<server>__<tool>`: two servers can never shadow each other's tools, and the policy names each one exactly.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.types import CallToolResult, TextContent

from .server import Upstream

SEP = "__"
NAME = re.compile(r"[a-z0-9][a-z0-9-]*\Z")  # no underscore: the first SEP always ends the server name
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_PAGES = 50


class ServersError(ValueError):
    pass


@dataclass(frozen=True)
class ServerSpec:
    name: str
    url: str = ""
    headers: dict = field(default_factory=dict)
    command: str = ""
    args: tuple = ()
    env: dict = field(default_factory=dict)
    cwd: str | None = None

    @property
    def transport(self) -> str:
        return "http" if self.url else "stdio"

    def resolved(self) -> ServerSpec:
        """The spec with every ${NAME} replaced from the environment."""

        def sub(text: str) -> str:
            def one(m: re.Match) -> str:
                value = os.environ.get(m.group(1))
                if value is None:
                    raise ServersError(f"server '{self.name}': environment variable {m.group(1)} is not set")
                return value

            return _VAR.sub(one, text)

        return replace(
            self, url=sub(self.url), command=sub(self.command), args=tuple(sub(a) for a in self.args),
            headers={k: sub(v) for k, v in self.headers.items()}, env={k: sub(v) for k, v in self.env.items()},
            cwd=sub(self.cwd) if self.cwd else None,
        )


def _strings(name: str, key: str, value: object) -> dict:
    if not isinstance(value, dict):
        raise ServersError(f"server '{name}': {key} must be a mapping")
    return {str(k): str(v) for k, v in value.items()}


def parse_servers(data: object) -> list[ServerSpec]:
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise ServersError("needs an 'mcpServers' mapping with at least one server")
    specs = []
    for raw_name, entry in servers.items():
        name = str(raw_name)
        if not NAME.match(name):
            raise ServersError(f"server name '{name}': use lower-case letters, digits and '-' only")
        if not isinstance(entry, dict):
            raise ServersError(f"server '{name}' must be a mapping")
        url, command = entry.get("url") or "", entry.get("command") or ""
        if bool(url) == bool(command):
            raise ServersError(f"server '{name}' needs either a url or a command")
        if entry.get("type") == "sse":
            raise ServersError(f"server '{name}': the legacy SSE transport is not supported, use streamable HTTP")
        args = entry.get("args") or []
        if not isinstance(args, list):
            raise ServersError(f"server '{name}': args must be a list")
        specs.append(ServerSpec(
            name=name, url=str(url), command=str(command), args=tuple(str(a) for a in args),
            headers=_strings(name, "headers", entry.get("headers") or {}),
            env=_strings(name, "env", entry.get("env") or {}),
            cwd=str(entry["cwd"]) if entry.get("cwd") else None,
        ))
    return specs


def load_servers(path: str | os.PathLike) -> list[ServerSpec]:
    try:
        return parse_servers(yaml.safe_load(Path(path).read_text(encoding="utf-8")))  # JSON is valid YAML
    except (OSError, yaml.YAMLError, ServersError) as e:
        raise ServersError(f"{path}: {e}") from e


class StdioUpstream(Upstream):
    """A tool server run as a child process. It inherits only a minimal environment plus its own `env`, never the
    broker's: one server cannot read another's credentials from it."""

    def __init__(self, spec: ServerSpec, call_timeout: float = 25.0) -> None:
        super().__init__(f"stdio:{spec.name}", call_timeout=call_timeout, name=spec.name)
        self.params = StdioServerParameters(command=spec.command, args=list(spec.args), env=dict(spec.env),
                                            cwd=spec.cwd)

    def open(self) -> Client:
        return Client(stdio_client(self.params))


def make_upstream(spec: ServerSpec, call_timeout: float = 25.0) -> Upstream:
    spec = spec.resolved()
    if spec.transport == "stdio":
        return StdioUpstream(spec, call_timeout)
    return Upstream(spec.url, call_timeout=call_timeout, headers=spec.headers, name=spec.name)


class Router:
    """Presents many upstreams as one. A server that is down only affects its own tools."""

    def __init__(self, specs: list[ServerSpec], call_timeout: float = 25.0) -> None:
        self.upstreams = {s.name: make_upstream(s, call_timeout) for s in specs}
        self.failed: dict[str, str] = {}  # server -> why its last tool listing failed

    async def start(self, wait: float = 60.0) -> None:
        """Start every server at once and wait for each. The supervisors keep retrying those that did not come up."""
        async def one(name: str, up: Upstream) -> None:
            try:
                await up.start(wait)
            except TimeoutError:
                self.failed[name] = up.last_error or f"not connected after {wait:.0f}s"

        await asyncio.gather(*(one(n, u) for n, u in self.upstreams.items()))
        if len(self.failed) == len(self.upstreams):
            why = "; ".join(f"{n}: {e}" for n, e in self.failed.items())
            await self.stop()
            raise RuntimeError(f"no tool server could be reached ({why})")

    async def stop(self) -> None:
        for up in self.upstreams.values():  # one at a time, newest scope last, so child processes exit cleanly
            await up.stop()

    async def tools_by_server(self) -> dict[str, list]:
        """Every tool of every server that is up now, renamed to <server>__<tool>."""
        async def one(name: str, up: Upstream) -> tuple[str, list | None]:
            if up.client is None:
                self.failed[name] = up.last_error or "not connected"
                return name, None
            try:
                tools = await up.all_tools()
            except Exception as e:  # noqa: BLE001  (one broken server must not hide the others)
                self.failed[name] = f"{type(e).__name__}: {e}"
                return name, None
            self.failed.pop(name, None)
            # Results reach the agent as inspected text only, so no output schema is promised: a client that saw
            # one would reject every result for lacking structured content.
            return name, [t.model_copy(update={"name": f"{name}{SEP}{t.name}", "output_schema": None}) for t in tools]

        listed = await asyncio.gather(*(one(n, u) for n, u in self.upstreams.items()))
        return {name: tools for name, tools in listed if tools is not None}

    async def call(self, tool: str, args: dict, agent: str) -> tuple[str, bool]:
        server, sep, name = tool.partition(SEP)
        up = self.upstreams.get(server)
        if not sep or up is None:
            return f"no tool server for '{tool}'", True
        return result_text(await up.call_tool(name, args, meta=None))


def result_text(result: CallToolResult) -> tuple[str, bool]:
    """The part of a result the broker can inspect. Content it cannot inspect is withheld, and says so."""
    parts = [c.text for c in result.content if isinstance(c, TextContent)]
    withheld = [c.type for c in result.content if not isinstance(c, TextContent)]
    if not parts and result.structured_content is not None:
        parts.append(json.dumps(result.structured_content, ensure_ascii=False))
    if withheld:
        parts.append(f"[dwarpal: withheld {len(withheld)} item(s) it cannot inspect: {', '.join(sorted(set(withheld)))}]")
    return "\n".join(parts), bool(result.is_error)
