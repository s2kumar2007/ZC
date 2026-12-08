"""The MCP proxy: streamable HTTP on $SENTINEL_BROKER_HOST:$SENTINEL_BROKER_PORT/mcp (broker contract).

Agents connect here with their own token; the broker connects upstream with the broker token and forwards the
verified agent id per call in _meta. Every tools/call result carries _meta["sentinel/decision"] and
_meta["sentinel/reason"]. The SOC dashboard is served from the same port (/dashboard).
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator

import httpx
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, TextContent

from . import __version__, identity
from .audit import AuditLog
from .broker import Broker
from .catalog import Catalog
from .config import Settings
from .policy import PolicyStore

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"
AGENT_META_KEY = "sentinel/agent"
RUN_HEADER = "x-sentinel-run"
TASK_HEADER = "x-dwarpal-task"  # optional: an orchestrator may pass the user's task to seed the intent lease
DELEGATION_HEADER = "x-dwarpal-on-behalf-of"  # optional: "hr" or "hr,support" when another agent asked for the call


async def wait_for(url: str, seconds: int = 110) -> None:
    async with httpx.AsyncClient(timeout=2) as client:
        for attempt in range(seconds):
            try:
                await client.get(url)
                return
            except httpx.TransportError:
                if attempt == 0:
                    print(f"dwarpal: waiting for the tool server at {url} ...", flush=True)
                await asyncio.sleep(1)
    raise RuntimeError(f"tool server at {url} not reachable after {seconds}s")


class Upstream:
    """The broker's MCP connection to the tool server, kept alive by a supervisor task.

    The connection lives in its own task (anyio scopes must be exited by the task that entered them) and never
    inside the server's lifespan scope: if it dies (a reset socket, a tool server restart), only the calls in flight
    fail, through the broker's per-tool fail mode, and the supervisor reconnects. Failed calls are never retried,
    because a write may already have executed.
    """

    def __init__(self, url: str, token: str, call_timeout: float = 25.0) -> None:
        self.url = url
        self.token = token
        self.call_timeout = call_timeout
        self.client: Client | None = None
        self.connected = asyncio.Event()
        self.reconnects = 0
        self._task: asyncio.Task | None = None

    async def start(self, wait: float = 120.0) -> None:
        self._task = asyncio.create_task(self._supervise())
        await asyncio.wait_for(self.connected.wait(), wait)

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(BaseException):
                await self._task

    async def _supervise(self) -> None:
        delay = 0.5
        while True:
            try:
                http = create_mcp_http_client(headers={"Authorization": f"Bearer {self.token}"})
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    self.client = client
                    self.connected.set()
                    delay = 0.5
                    await asyncio.Event().wait()  # hold the connection until it fails or we are cancelled
            except asyncio.CancelledError:
                raise
            except BaseException as e:  # noqa: BLE001  (ExceptionGroup from the transport's task group)
                if self.connected.is_set():
                    self.reconnects += 1
                print(f"dwarpal: upstream connection lost ({type(e).__name__}); reconnecting", flush=True)
            finally:
                self.client = None
                self.connected.clear()
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    async def get(self) -> Client:
        if self.client is None:
            await asyncio.wait_for(self.connected.wait(), self.call_timeout)
        assert self.client is not None
        return self.client

    async def call_tool(self, tool: str, args: dict, meta: dict):
        client = await self.get()
        return await asyncio.wait_for(client.call_tool(tool, args, meta=meta), self.call_timeout)

    async def list_tools(self):
        client = await self.get()
        return await asyncio.wait_for(client.list_tools(), self.call_timeout)


def build(settings: Settings | None = None) -> tuple[Server, Broker, Settings]:
    settings = settings or Settings()
    catalog = Catalog(settings.catalog_dir)
    audit = AuditLog(settings.audit_log, settings.key_path(), fsync=settings.audit_fsync)
    holder: dict = {}

    def on_reload(event: dict) -> None:
        broker_obj = holder.get("broker")
        fields = {
            "kind": "policy",
            "run_id": "",
            "agent": "system",
            "tool": "(policy-reload)",
            "decision": "MONITOR",
            "reason": (
                f"policy {event.get('version')} loaded (previous {event.get('previous')})"
                if event.get("ok")
                else f"policy reload rejected, keeping {event.get('kept_version')}: {event.get('error')}"
            ),
            "policy_event": event,
        }
        if "policy" in holder:
            fields["thresholds"] = holder["policy"].data.get("thresholds")
        if broker_obj is not None:
            broker_obj.record_event(fields)
        else:
            holder.setdefault("pending", []).append(fields)

    policy = PolicyStore(settings.policy_path, on_reload=on_reload)
    holder["policy"] = policy
    upstream = Upstream(settings.upstream_url, settings.broker_token())

    async def upstream_call(tool: str, args: dict, agent: str) -> tuple[str, bool]:
        result = await upstream.call_tool(tool, args, meta={AGENT_META_KEY: agent})
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        return text, bool(result.is_error)

    broker = Broker(
        catalog,
        policy,
        audit,
        upstream_call,
        settings.approver_url,
        approver_timeout=settings.approver_timeout,
        decide_budget=settings.decide_budget,
    )
    holder["broker"] = broker
    for fields in holder.pop("pending", []):
        fields["thresholds"] = policy.data.get("thresholds")
        broker.record_event(fields)
    broker.record_event(
        {
            "kind": "startup",
            "run_id": "",
            "agent": "system",
            "tool": "(broker-start)",
            "decision": "MONITOR",
            "reason": f"Dwarpal {__version__} started; policy {policy.version}; catalogue {catalog.version()}",
            "thresholds": policy.data.get("thresholds"),
            "signing_key": audit.kid,
        }
    )

    async def recheck_tools() -> None:
        """Re-read the upstream tool list and compare it with the pinned definitions (rug-pull detection)."""
        try:
            fresh = await upstream.list_tools()
        except Exception as e:  # noqa: BLE001  (an unreachable tool server shows up on the next call anyway)
            print(f"dwarpal: tool recheck failed: {type(e).__name__}", flush=True)
            return
        for name in broker.check_tools(fresh.tools):
            print(f"dwarpal: tool {name} changed after pinning; calls to it are now blocked", flush=True)

    async def recheck_loop() -> None:
        while True:
            await asyncio.sleep(settings.tool_recheck)
            await recheck_tools()

    @contextlib.asynccontextmanager
    async def lifespan(server) -> AsyncIterator[dict]:
        await wait_for(settings.upstream_url)
        await upstream.start()
        task = None
        try:
            tools = await upstream.list_tools()
            broker.set_tools(tools.tools)
            print(f"dwarpal: connected upstream, {len(tools.tools)} tools pinned", flush=True)
            task = asyncio.create_task(recheck_loop()) if settings.tool_recheck > 0 else None
            yield {"tools": tools}
        finally:
            if task is not None:
                task.cancel()
            await upstream.stop()

    def who(ctx) -> identity.Identity:
        headers = ctx.request.headers
        return identity.verify(catalog, headers.get("authorization"), headers.get("x-sentinel-agent"))

    async def list_tools(ctx, params) -> ListToolsResult:
        ident = who(ctx)
        all_tools: ListToolsResult = ctx.lifespan_context["tools"]
        if not ident.verified:
            return ListToolsResult(tools=[])
        await recheck_tools()
        # agents only ever see the pinned definitions, and never a tool whose definition has changed
        delegators, _ = broker.delegation_chain(ident.agent, ctx.request.headers.get(DELEGATION_HEADER, ""))
        visible = broker.visible_tools(ident.agent, delegators) - set(broker.tool_drift)
        defs = broker.tool_defs or {t.name: t for t in all_tools.tools}  # pinned, or re-approved
        return ListToolsResult(tools=[t for name, t in defs.items() if name in visible])

    async def call_tool(ctx, params) -> CallToolResult:
        headers = ctx.request.headers
        ident = who(ctx)
        run_id = headers.get(RUN_HEADER, "")
        text, is_error, decision, reason = await broker.handle_call(
            ident, run_id, params.name, params.arguments or {}, headers.get(TASK_HEADER, ""),
            headers.get(DELEGATION_HEADER, ""),
        )
        meta = {DECISION_META_KEY: decision, REASON_META_KEY: reason}
        return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)

    server = Server("dwarpal", version=__version__, lifespan=lifespan, on_list_tools=list_tools, on_call_tool=call_tool)
    return server, broker, settings


async def serve(settings: Settings | None = None) -> None:
    server, broker, settings = build(settings)
    routes = []
    if settings.dashboard:
        from .dashboard import routes as dashboard_routes

        routes = dashboard_routes(broker, settings)
    if settings.metrics:
        from .metrics import routes as metrics_routes

        routes = routes + metrics_routes(broker)
    app = server.streamable_http_app(host=settings.host, custom_starlette_routes=routes)
    print(
        f"dwarpal {__version__}: MCP on http://{settings.host}:{settings.port}/mcp -> {settings.upstream_url}; "
        f"audit {settings.audit_log}; policy {broker.policy.version}",
        flush=True,
    )
    if settings.dashboard:
        print(f"dwarpal: SOC dashboard on http://{settings.host}:{settings.port}/dashboard", flush=True)
    if settings.metrics:
        print(f"dwarpal: Prometheus metrics on http://{settings.host}:{settings.port}/metrics", flush=True)
    if broker.tool_approvals.enabled:
        print(f"dwarpal: changed tools can be re-approved via {broker.tool_approvals.path} "
              f"({len(broker.tool_approvals.trusted)} approver key(s))", flush=True)
    config = uvicorn.Config(app, host=settings.host, port=settings.port, log_level="warning")
    await uvicorn.Server(config).serve()
