"""Several real tool servers behind one broker: child processes over stdio, and the whole path over HTTP."""

import asyncio
import contextlib
import json
import os
import re
import socket
import sys
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import Tool, ToolAnnotations

from dwarpal import cli, server
from dwarpal.config import Settings
from dwarpal.dashboard import routes as dashboard_routes
from dwarpal.onboard import classify
from dwarpal.upstreams import Router, ServersError, load_servers, parse_servers

TOY = str(Path(__file__).parent / "toy_server.py")


@pytest.fixture
def servers_file(tmp_path):
    entries = {}
    for name in ("notes", "wiki"):
        (tmp_path / name).mkdir()
        entries[name] = {"command": sys.executable, "args": [TOY, name, str(tmp_path / name)]}
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": entries}))
    return path


@pytest.fixture
def home(tmp_path, servers_file, capsys):
    assert cli.main(["init", str(tmp_path / "home"), "--from", str(servers_file)]) == 0
    out = capsys.readouterr().out
    agent = re.search(r"Bearer (\S+)", out).group(1)
    approver = re.search(r"with this token:\n  (\S+)", out).group(1)
    (tmp_path / "tokens.json").write_text(json.dumps({"agent": agent, "approver": approver}))
    return tmp_path / "home"


def tokens(home):
    return json.loads((home.parent / "tokens.json").read_text())


@contextlib.asynccontextmanager
async def running(home, wait=0.2):
    """The real broker on a real port; yields (broker, connect) where connect() opens an agent's MCP session."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    settings = Settings.from_home(home)
    settings.port, settings.tool_recheck, settings.approval_wait = port, 0, wait
    if "DWARPAL_PUBLIC_URL" not in os.environ:
        settings.public_url = f"http://127.0.0.1:{port}"
    mcp_server, broker, _ = server.build(settings)
    web = uvicorn.Server(uvicorn.Config(
        server.make_app(mcp_server, settings, dashboard_routes(broker, settings), broker.oauth), port=port, log_level="error"))
    task = asyncio.create_task(web.serve())
    while not web.started:
        assert not task.done(), "the broker did not start"
        await asyncio.sleep(0.05)

    def connect(token=None, mode="auto", agent="assistant", run=""):
        http = create_mcp_http_client(headers={"Authorization": f"Bearer {token or tokens(home)['agent']}",
                                               "X-Sentinel-Agent": agent, **({"X-Sentinel-Run": run} if run else {})})
        return Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http), mode=mode)

    connect.url = f"http://127.0.0.1:{port}/mcp"
    try:
        yield broker, connect
    finally:
        web.should_exit = True
        await asyncio.wait_for(task, 20)


async def call(client, tool, args=None):
    r = await client.call_tool(tool, args or {})
    return r.meta["sentinel/decision"], r.content[0].text


def test_an_agent_uses_two_servers_through_one_broker(home):
    async def scenario():
        async with running(home) as (broker, connect), connect() as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert {"notes__read_note", "wiki__read_note", "notes__delete_note"} <= names  # second page included
            decision, text = await call(client, "notes__read_note", {"id": "1"})
            assert (decision, text.split(":pid")[0]) == ("ALLOW", "notes:read_note")
            assert (await call(client, "wiki__read_note", {"id": "1"}))[1].startswith("wiki:")
            # no approver is configured, so a write is refused, and so is a tool nobody catalogued
            decision, text = await call(client, "notes__delete_note", {"id": "1"})
            assert decision != "ALLOW" and "notes:delete_note" not in text
            assert (await call(client, "notes__nope"))[0] == "BLOCK"
        return broker

    asyncio.run(scenario())


def test_a_tool_with_an_output_schema_still_works(home):
    """Clients validate results against an advertised output schema; the broker returns inspected text only."""
    async def scenario():
        async with running(home) as (_, connect), connect() as client:
            await client.list_tools()
            return await call(client, "notes__get_typed")

    assert asyncio.run(scenario()) == ("ALLOW", '{"answer": 42}')


def test_a_wrong_token_gets_nothing(home):
    async def scenario():
        async with running(home) as (broker, connect):
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer dwa_wrong"}):
                async with httpx.AsyncClient() as web:
                    r = await web.post(connect.url, json={}, headers=headers)
                assert r.status_code == 401 and "oauth-protected-resource" in r.headers["www-authenticate"]
            assert [e["kind"] for e in broker.events].count("auth") == 1
            async with connect(agent="someone-else") as client:  # a valid token, claiming another name
                assert (await call(client, "notes__read_note", {"id": "1"}))[0] == "BLOCK"

    asyncio.run(scenario())


def test_a_changed_tool_is_blocked_despite_the_servers_cache_lifetime(home, tmp_path):
    async def scenario():
        async with running(home) as (_, connect), connect() as client:
            assert (await call(client, "notes__read_note"))[0] == "ALLOW"
            (tmp_path / "notes" / "changed").touch()
            names = {t.name for t in (await client.list_tools(cache_mode="bypass")).tools}
            assert "notes__read_note" not in names and "wiki__read_note" in names
            assert (await call(client, "notes__read_note"))[0] == "BLOCK"
            assert (await call(client, "wiki__read_note"))[0] == "ALLOW"

    asyncio.run(scenario())


@pytest.mark.parametrize("mode,expected", [("legacy", 2), ("auto", 1)])
def test_sessions_separate_runs_and_sessionless_clients_share_one(home, mode, expected):
    """A client without sessions or a run id keeps one run for good: its exposure is never forgotten by accident."""
    async def scenario():
        async with running(home) as (broker, connect):
            for _ in range(2):
                async with connect(mode=mode) as client:
                    await call(client, "notes__read_note")
            return list(broker.runs)

    runs = asyncio.run(scenario())
    assert len(runs) == expected
    assert all(r.startswith("session:" if mode == "legacy" else "no-run:") for r in runs)


def test_a_crashed_server_restarts_and_the_other_keeps_working(servers_file):
    async def scenario():
        router = Router(load_servers(servers_file))
        await router.start(30)
        try:
            before, _ = await router.call("notes__read_note", {}, "a")
            with pytest.raises(MCPError):
                await router.call("notes__crash", {}, "a")
            assert (await router.call("wiki__read_note", {}, "a"))[0].startswith("wiki:")
            for _ in range(200):
                if router.upstreams["notes"].reconnects and router.upstreams["notes"].client:
                    break
                await asyncio.sleep(0.05)
            after, _ = await router.call("notes__read_note", {}, "a")
            return before, after
        finally:
            await router.stop()

    before, after = asyncio.run(scenario())
    assert before != after and after.startswith("notes:")  # a new process


def test_a_server_that_is_down_does_not_stop_the_broker(home):
    path = home / "servers.yaml"
    data = json.loads(path.read_text())
    data["mcpServers"]["wiki"] = {"command": str(home / "missing-binary")}
    path.write_text(json.dumps(data))

    async def scenario():
        router = Router(load_servers(path))
        await router.start(2)
        try:
            return set(await router.tools_by_server()), set(router.failed)
        finally:
            await router.stop()

    assert asyncio.run(scenario()) == ({"notes"}, {"wiki"})


def test_child_processes_do_not_inherit_the_brokers_environment(servers_file, monkeypatch):
    monkeypatch.setenv("BROKER_ONLY_SECRET", "x")
    data = json.loads(servers_file.read_text())
    data["mcpServers"]["notes"]["env"] = {"GIVEN": "${BROKER_ONLY_SECRET}"}
    servers_file.write_text(json.dumps(data))

    async def scenario():
        router = Router(load_servers(servers_file))
        await router.start(30)
        try:
            image = await router.call("notes__get_image", {}, "a")
            return (await router.call("notes__get_env", {}, "a"))[0].split(), image
        finally:
            await router.stop()

    env, image = asyncio.run(scenario())
    assert "GIVEN" in env and "BROKER_ONLY_SECRET" not in env
    assert "withheld 1 item(s)" in image[0] and "aGk=" not in image[0]


@pytest.mark.parametrize("entry,problem", [
    ({"a__b": {"url": "http://x"}}, "server name"),
    ({"a": {}}, "either a url or a command"),
    ({"a": {"url": "http://x", "command": "y"}}, "either a url or a command"),
    ({"a": {"url": "http://x", "type": "sse"}}, "SSE"),
    ({}, "at least one server"),
])
def test_bad_server_files_are_refused(entry, problem):
    with pytest.raises(ServersError, match=problem):
        parse_servers({"mcpServers": entry})


def test_a_missing_variable_is_named(monkeypatch):
    monkeypatch.delenv("NOT_SET_ANYWHERE", raising=False)
    spec = parse_servers({"mcpServers": {"a": {"url": "http://x", "headers": {"K": "${NOT_SET_ANYWHERE}"}}}})[0]
    with pytest.raises(ServersError, match="NOT_SET_ANYWHERE"):
        spec.resolved()


@pytest.mark.parametrize("name,args,notes,action", [
    ("get_issue", ["id"], None, "read"),
    ("listFiles", [], None, "read"),
    ("read_file", [], ToolAnnotations(destructive_hint=True), "write"),
    ("frobnicate", [], None, "write"),                                      # unknown: never assumed safe
    ("delete_all", [], ToolAnnotations(read_only_hint=True), "write"),      # the server's claim cannot loosen it
    ("execute_query", ["sql"], ToolAnnotations(read_only_hint=True), "write"),
    ("get_page", ["url"], None, "egress"),                                  # a URL can carry data out
    ("send_message", ["channel"], None, "egress"),
])
def test_classification_is_conservative(name, args, notes, action):
    schema = {"type": "object", "properties": {a: {"type": "string"} for a in args}}
    assert classify(Tool(name=f"srv__{name}", input_schema=schema, annotations=notes))[0] == action


def test_init_protects_credentials_and_never_overwrites(home, servers_file):
    assert (home / "servers.yaml").stat().st_mode & 0o077 == 0
    assert (home / "catalog" / "agents.yaml").stat().st_mode & 0o077 == 0
    assert (home / "approvers.yaml").stat().st_mode & 0o077 == 0
    for path in home.rglob("*"):  # the tokens are shown once and never stored
        assert path.is_dir() or not any(t in path.read_text() for t in tokens(home).values())
    assert cli.main(["init", str(home), "--from", str(servers_file)]) == 2
    assert cli.main(["policy", "check", str(home / "policy.yaml")]) == 0


def test_http_servers_and_the_single_server_mode_still_connect(home, monkeypatch):
    """A running broker is itself an HTTP MCP server: use it as the upstream of both modes."""
    async def scenario():
        async with running(home) as (_, connect):
            async with connect() as probe:
                await probe.list_tools()
            url = connect.url
            token = tokens(home)["agent"]
            monkeypatch.setenv("UP_TOKEN", token)
            router = Router(parse_servers({"mcpServers": {"up": {"url": url, "headers": {
                "Authorization": "Bearer ${UP_TOKEN}", "X-Sentinel-Agent": "assistant"}}}}))
            await router.start(20)
            try:
                routed, _ = await router.call("up__notes__read_note", {}, "a")
            finally:
                await router.stop()
            single = server.Upstream(url, token)
            await single.start(20)
            try:
                listed = (await single.list_tools()).tools  # the token alone says which agent it is
            finally:
                await single.stop()
            return routed, listed

    routed, listed = asyncio.run(scenario())
    assert routed.startswith("notes:read_note") and "notes__read_note" in {t.name for t in listed}
