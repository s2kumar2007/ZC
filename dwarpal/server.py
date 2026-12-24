"""The MCP proxy: streamable HTTP on $SENTINEL_BROKER_HOST:$SENTINEL_BROKER_PORT/mcp (broker contract).

Agents connect here with their own token; the broker connects upstream with the broker token and forwards the
verified agent id per call in _meta. Every tools/call result carries _meta["sentinel/decision"] and
_meta["sentinel/reason"]. The SOC dashboard is served from the same port (/dashboard).
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import CONNECTION_CLOSED, CallToolResult, ListToolsResult, TextContent

from . import __version__, identity
from .approvals import ApprovalQueue, Webhook
from .audit import AuditLog
from .broker import Broker
from .catalog import Catalog
from .config import Settings
from .policy import PolicyStore
from .store import open_store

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


def root_cause(e: BaseException) -> str:
    """The error inside a transport's exception group, which names nothing useful itself."""
    while isinstance(e, BaseExceptionGroup) and e.exceptions:
        e = e.exceptions[0]
    return f"{type(e).__name__}: {e}"


class Upstream:
    """The broker's MCP connection to the tool server, kept alive by a supervisor task.

    The connection lives in its own task (anyio scopes must be exited by the task that entered them) and never
    inside the server's lifespan scope: if it dies (a reset socket, a tool server restart), only the calls in flight
    fail, through the broker's per-tool fail mode, and the supervisor reconnects. Failed calls are never retried,
    because a write may already have executed.
    """

    def __init__(
        self, url: str, token: str = "", call_timeout: float = 25.0, headers: dict | None = None, name: str = "upstream"
    ) -> None:
        self.url = url
        self.name = name
        self.headers = dict(headers or {})
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.call_timeout = call_timeout
        self.client: Client | None = None
        self.connected = asyncio.Event()
        self.reconnects = 0
        self.last_error = ""
        self._dropped = asyncio.Event()
        self._task: asyncio.Task | None = None

    async def start(self, wait: float = 120.0) -> None:
        self._task = asyncio.create_task(self._supervise())
        await asyncio.wait_for(self.connected.wait(), wait)

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(BaseException):
                await self._task

    def open(self) -> Client:
        return Client(streamable_http_client(self.url, http_client=create_mcp_http_client(headers=self.headers)))

    async def _supervise(self) -> None:
        delay = 0.5
        while True:
            try:
                self._dropped.clear()
                async with self.open() as client:
                    self.client = client
                    self.connected.set()
                    delay = 0.5
                    await self._dropped.wait()  # hold the connection until it fails or we are cancelled
                raise ConnectionError("connection closed by the tool server")
            except asyncio.CancelledError:
                raise
            except BaseException as e:  # noqa: BLE001  (ExceptionGroup from the transport's task group)
                if self.connected.is_set():
                    self.reconnects += 1
                self.last_error = root_cause(e)
                print(f"dwarpal: {self.name} connection lost ({self.last_error}); reconnecting", flush=True)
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
        return await self._request(lambda client: client.call_tool(tool, args, meta=meta))

    async def list_tools(self, cursor: str | None = None):
        # never from the client cache: its lifetime is set by the tool server, which could hide a changed definition
        return await self._request(lambda client: client.list_tools(cursor=cursor, cache_mode="bypass"))

    async def all_tools(self) -> list:
        """The complete tool list, following pagination."""
        tools, cursor, seen = [], None, set()
        while True:
            page = await self.list_tools(cursor)
            tools += page.tools
            cursor = page.next_cursor
            if not cursor:
                return tools
            if cursor in seen or len(seen) >= 50:
                raise RuntimeError("the tool list does not end")
            seen.add(cursor)

    async def _request(self, send):
        client = await self.get()
        try:
            return await asyncio.wait_for(send(client), self.call_timeout)
        except MCPError as e:
            if e.error.code == CONNECTION_CLOSED and client is self.client:
                self._dropped.set()  # a child process that exits closes quietly: tell the supervisor to restart it
            raise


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
    router = upstream = None
    if settings.servers_file:
        from .upstreams import Router, load_servers

        router = Router(load_servers(settings.servers_file))
    else:
        upstream = Upstream(settings.upstream_url, settings.broker_token())
    pinned_servers: set[str] = set()

    async def upstream_call(tool: str, args: dict, agent: str) -> tuple[str, bool]:
        result = await upstream.call_tool(tool, args, meta={AGENT_META_KEY: agent})
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        return text, bool(result.is_error)

    queue = None
    if settings.approvers_file and not settings.approver_url:
        alert = Webhook(settings.alert_webhook, f"{settings.public_url}/dashboard") if settings.alert_webhook else None
        queue = ApprovalQueue(settings.approval_wait, settings.approval_keep, alert)
    broker = Broker(
        catalog,
        policy,
        audit,
        router.call if router is not None else upstream_call,
        settings.approver_url,
        approver_timeout=settings.approver_timeout,
        decide_budget=settings.decide_budget,
        approvals=queue,
        store=open_store(settings.home) if settings.home else None,
    )
    holder["broker"] = broker
    if settings.home:
        from .oauth import Provider

        broker.oauth = Provider(broker, broker.store, settings.approvers_file, settings.public_url)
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

    async def fresh_router_tools() -> list:
        """The current tools of every server that is up. A server seen for the first time (it was down when the
        broker started) is pinned now; one that reconnects is compared with its existing pins."""
        by_server = await router.tools_by_server()
        for name, tools in by_server.items():
            if name not in pinned_servers:
                pinned_servers.add(name)
                broker.set_tools(tools)
                print(f"dwarpal: {name}: connected, {len(tools)} tools pinned", flush=True)
        return [t for tools in by_server.values() for t in tools]

    async def recheck_tools() -> None:
        """Re-read the upstream tool list and compare it with the pinned definitions (rug-pull detection)."""
        if router is not None:
            fresh = await fresh_router_tools()
            for name in broker.check_tools(fresh):
                print(f"dwarpal: tool {name} changed after pinning; calls to it are now blocked", flush=True)
            return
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
        if router is None:
            await wait_for(settings.upstream_url)
        connection = router if router is not None else upstream
        await connection.start()
        task = None
        try:
            if router is not None:
                tools = ListToolsResult(tools=await fresh_router_tools())
                for name in broker.check_tools(tools.tools):  # against the pins of the previous run
                    print(f"dwarpal: tool {name} changed while the broker was off; it is blocked", flush=True)
                for name, why in router.failed.items():
                    print(f"dwarpal: {name}: not available yet ({why}); still retrying", flush=True)
            else:
                tools = await upstream.list_tools()
                broker.set_tools(tools.tools)
                print(f"dwarpal: connected upstream, {len(tools.tools)} tools pinned", flush=True)
            task = asyncio.create_task(recheck_loop()) if settings.tool_recheck > 0 else None
            yield {"tools": tools}
        finally:
            if task is not None:
                task.cancel()
            await connection.stop()

    def signed_in(ctx):
        user = ctx.request.scope.get("user")
        return user.access_token if broker.oauth is not None and isinstance(user, AuthenticatedUser) else None

    def who(ctx) -> identity.Identity:
        headers = ctx.request.headers
        token = signed_in(ctx)
        if token is not None:  # already checked by the web layer, which refuses everyone else
            return identity.confirm(token.subject, headers.get("x-sentinel-agent"), (token.claims or {}).get("app", ""))
        return identity.verify(catalog, headers.get("authorization"), headers.get("x-sentinel-agent"))

    async def list_tools(ctx, params) -> ListToolsResult:
        ident = who(ctx)
        all_tools: ListToolsResult = ctx.lifespan_context["tools"]
        if not ident.verified:
            return ListToolsResult(tools=[])
        await recheck_tools()
        # agents only ever see the pinned definitions, and never a tool whose definition has changed
        delegators, _ = broker.delegation_chain(ident.agent, ctx.request.headers.get(DELEGATION_HEADER, ""))
        visible = broker.visible_tools(ident.agent, delegators)
        if not broker.watching():
            visible -= set(broker.tool_drift)
        defs = broker.tool_defs or {t.name: t for t in all_tools.tools}  # pinned, or re-approved
        return ListToolsResult(tools=[t for name, t in defs.items() if name in visible])

    async def call_tool(ctx, params) -> CallToolResult:
        headers = ctx.request.headers
        ident = who(ctx)
        run_id = headers.get(RUN_HEADER, "")
        if not run_id and router is not None and headers.get("mcp-session-id"):
            # ordinary MCP clients send no run id: one session is one run, not the agent's whole lifetime
            run_id = f"session:{headers['mcp-session-id']}"
        token = signed_in(ctx)
        if not run_id and token is not None and (token.claims or {}).get("connection"):
            run_id = f"connection:{token.claims['connection']}"  # two people's apps never share one run
        text, is_error, decision, reason = await broker.handle_call(
            ident, run_id, params.name, params.arguments or {}, headers.get(TASK_HEADER, ""),
            headers.get(DELEGATION_HEADER, ""),
        )
        meta = {DECISION_META_KEY: decision, REASON_META_KEY: reason}
        return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)

    server = Server("dwarpal", version=__version__, lifespan=lifespan, on_list_tools=list_tools, on_call_tool=call_tool)
    return server, broker, settings


def make_app(server: Server, settings: Settings, routes: list, oauth=None):
    """The web app. On a loopback address only known Host headers are accepted (DNS rebinding protection), so a
    reverse proxy's public name has to be one of them."""
    public = urlsplit(settings.public_url)
    sign_in: dict = {}
    if oauth is not None:
        from .oauth import check_public_url

        check_public_url(settings.public_url)
        sign_in = {"auth": oauth.settings(), "auth_server_provider": oauth, "token_verifier": oauth}
        routes = [*routes, *oauth.routes()]
    security = None
    if settings.host in ("127.0.0.1", "localhost", "::1"):
        local = ("127.0.0.1:*", "localhost:*", "[::1]:*")
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[*local, public.netloc],
            allowed_origins=[*(f"http://{h}" for h in local), f"{public.scheme}://{public.netloc}"],
        )
    return server.streamable_http_app(host=settings.host, custom_starlette_routes=routes, transport_security=security,
                                      **sign_in)


def lock_home(home: str):
    """Two brokers writing one audit chain would break it: the second refuses to start. Hold the returned file."""
    try:
        import fcntl
    except ImportError:  # Windows has no flock
        return None
    handle = open(Path(home) / ".lock", "w")  # noqa: SIM115
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise RuntimeError(f"another dwarpal is already running from {home}") from None
    return handle


async def serve(settings: Settings | None = None) -> None:
    lock = lock_home(settings.home) if settings is not None and settings.home else None
    try:
        await _serve(settings)
    finally:
        if lock is not None:
            lock.close()


async def _serve(settings: Settings | None) -> None:
    server, broker, settings = build(settings)
    routes = []
    if settings.dashboard:
        from .dashboard import routes as dashboard_routes

        routes = dashboard_routes(broker, settings)
    if settings.metrics:
        from .metrics import routes as metrics_routes

        routes = routes + metrics_routes(broker)
    app = make_app(server, settings, routes, broker.oauth)
    print(
        f"dwarpal {__version__}: MCP on http://{settings.host}:{settings.port}/mcp -> {settings.servers_file or settings.upstream_url}; "
        f"audit {settings.audit_log}; policy {broker.policy.version}",
        flush=True,
    )
    if broker.watching():
        print("dwarpal: WATCH MODE: calls are recorded but nothing is blocked (policy.yaml: mode)", flush=True)
    if settings.dashboard:
        print(f"dwarpal: SOC dashboard on http://{settings.host}:{settings.port}/dashboard", flush=True)
    if settings.metrics:
        print(f"dwarpal: Prometheus metrics on http://{settings.host}:{settings.port}/metrics", flush=True)
    if broker.tool_approvals.enabled:
        print(f"dwarpal: changed tools can be re-approved via {broker.tool_approvals.path} "
              f"({len(broker.tool_approvals.trusted)} approver key(s))", flush=True)
    config = uvicorn.Config(app, host=settings.host, port=settings.port, log_level="warning")
    await uvicorn.Server(config).serve()
