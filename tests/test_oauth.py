"""Connecting an AI app with OAuth: the whole flow with the MCP library's own client, and ways to abuse it."""

import asyncio
import base64
import hashlib
import re
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata
from test_multiserver import call, home, running, servers_file, tokens  # noqa: F401  (fixtures)
from test_product import UI, browser, sign_in

from dwarpal import access, cli
from dwarpal.audit import iter_records
from dwarpal.oauth import check_public_url
from dwarpal.store import StateStore

BACK = "https://app.example/callback"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


class Memory:
    def __init__(self):
        self.tokens = self.client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):  # noqa: F811
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


async def approve(web, url, token, agent="assistant", decision="allow"):
    """What the person does in the browser. Returns the address the browser is sent back to."""
    assert "app.example" in (await web.get(url)).text
    chosen = await web.post(url, data={"token": token})
    assert chosen.status_code == 200, chosen.text
    step = re.search(r'name="step" value="([^"]+)"', chosen.text).group(1)
    done = await web.post(url, data={"step": step, "agent": agent, "decision": decision})
    assert done.status_code == 303, done.text
    return {k: v[0] for k, v in parse_qs(urlsplit(done.headers["location"]).query).items()}


def app(connect, home, web, memory):  # noqa: F811
    """An AI app that knows nothing but the URL."""
    back = {}

    async def redirect(url):
        reply = await web.get(url)
        back.update(await approve(web, reply.headers["location"], tokens(home)["approver"]))

    async def callback():
        return AuthorizationCodeResult(code=back["code"], state=back.get("state"), iss=back.get("iss"))

    auth = OAuthClientProvider(connect.url, OAuthClientMetadata(redirect_uris=[BACK], client_name="Test App"),
                               memory, redirect, callback)
    return Client(streamable_http_client(connect.url, http_client=create_mcp_http_client(auth=auth)))


async def register(web, **extra):
    r = await web.post("/register", json={"redirect_uris": [BACK], "client_name": "App",
                                          "token_endpoint_auth_method": "none", **extra})
    return r


async def consent_url(web, client_id, **extra):
    r = await web.get("/authorize", params={"client_id": client_id, "redirect_uri": BACK, "response_type": "code",
                                            "code_challenge": CHALLENGE, "code_challenge_method": "S256",
                                            "state": "s1", **extra})
    return r.headers["location"]


async def trade(web, client_id, **form):
    return await web.post("/token", data={"client_id": client_id, **form})


async def connected(web, home, **choice):  # noqa: F811
    client_id = (await register(web)).json()["client_id"]
    back = await approve(web, await consent_url(web, client_id), tokens(home)["approver"], **choice)
    assert back["state"] == "s1"
    form = {"grant_type": "authorization_code", "code": back["code"], "redirect_uri": BACK, "code_verifier": VERIFIER}
    return client_id, form, await trade(web, client_id, **form)


async def accepted(web, token):
    return (await web.post("/mcp", json={}, headers={"Authorization": f"Bearer {token}"})).status_code != 401


def test_an_app_connects_with_only_the_url(home):  # noqa: F811
    async def scenario():
        memory = Memory()
        async with running(home) as (_, connect), browser(connect) as web:
            async with app(connect, home, web, memory) as client:
                assert (await call(client, "notes__read_note", {"id": "1"}))[0] == "ALLOW"
                assert (await call(client, "notes__delete_note", {"id": "1"}))[0] == "STEP_UP"  # the agent's policy
        async with running(home) as (broker, connect), browser(connect) as web:  # still connected after a restart
            assert await accepted(web, memory.tokens.access_token)
            [c] = broker.oauth.connections()
            assert (c["app"], c["host"], c["agent"], c["approver"]) == ("Test App", "app.example", "assistant", "admin")
        return memory.tokens

    issued = asyncio.run(scenario())
    records = list(iter_records(str(home / "audit" / "audit.jsonl")))
    assert any(r["kind"] == "connection" and "admin connected Test App" in r["reason"] for r in records)
    assert next(r for r in records if r["kind"] == "tool_call")["via"] == "Test App"
    raw = b"".join(p.read_bytes() for p in home.glob("state.db*"))
    assert issued.access_token.encode() not in raw and issued.refresh_token.encode() not in raw


def test_an_agent_token_cannot_connect_an_app(home):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            url = await consent_url(web, (await register(web)).json()["client_id"])
            page = await web.get(url)
            assert page.headers["x-frame-options"] == "DENY" and "assistant" not in page.text
            assert (await web.post(url, data={"token": tokens(home)["agent"]})).status_code == 401
            for form in ({"decision": "allow", "agent": "assistant"},
                         {"decision": "allow", "agent": "assistant", "step": ""}):  # skipping the sign-in
                assert (await web.post(url, data=form)).status_code == 401

    asyncio.run(scenario())


def test_an_app_token_cannot_approve_or_open_the_dashboard(home):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            token = (await connected(web, home))[2].json()["access_token"]
            assert (await sign_in(web, token)).status_code == 401
            headers = {**UI, "Authorization": f"Bearer {token}"}
            assert (await web.get("/dashboard/api/state", headers=headers)).status_code == 401
            r = await web.post("/dashboard/api/approvals", json={"id": "x", "approve": True}, headers=headers)
            assert r.status_code == 401

    asyncio.run(scenario())


def test_denying_and_unknown_agents(home):  # noqa: F811
    async def scenario():
        async with running(home) as (broker, connect), browser(connect) as web:
            client_id = (await register(web)).json()["client_id"]
            url = await consent_url(web, client_id)
            back = await approve(web, url, tokens(home)["approver"], decision="deny")
            assert back["error"] == "access_denied" and "code" not in back
            assert (await web.get(url)).status_code == 400  # used up
            with pytest.raises(AssertionError, match="Choose an agent"):
                await approve(web, await consent_url(web, client_id), tokens(home)["approver"], agent="nobody")
            assert broker.oauth.connections() == []

    asyncio.run(scenario())


def test_codes_work_once_and_only_with_the_right_proof(home):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            client_id, form, first = await connected(web, home)
            assert first.status_code == 200 and (await trade(web, client_id, **form)).status_code == 400
            back = await approve(web, await consent_url(web, client_id), tokens(home)["approver"])
            fresh = {**form, "code": back["code"]}
            other = (await register(web)).json()["client_id"]
            assert (await trade(web, other, **fresh)).status_code == 400  # another app stole the code
            assert (await trade(web, client_id, **{**fresh, "code_verifier": "w" * 64})).status_code == 400
            assert (await trade(web, client_id, **{**fresh, "redirect_uri": "https://evil.example/"})).status_code == 400

    asyncio.run(scenario())


def test_refresh_rotates_and_a_replayed_token_ends_the_connection(home):  # noqa: F811
    async def scenario():
        async with running(home) as (broker, connect), browser(connect) as web:
            client_id, _, r = await connected(web, home)
            old = r.json()
            refresh = {"grant_type": "refresh_token", "refresh_token": old["refresh_token"]}
            new = (await trade(web, client_id, **refresh)).json()
            assert await accepted(web, new["access_token"]) and await accepted(web, old["access_token"])
            # a retry at almost the same moment fails, but does no harm
            assert (await trade(web, client_id, **refresh)).status_code == 400
            assert await accepted(web, new["access_token"])
            [grant] = broker.store.grants()
            broker.store.save_grant({**grant, "rotated": time.time() - 61, "old_access_until": time.time() - 1})
            assert not await accepted(web, old["access_token"])
            assert (await trade(web, client_id, **refresh)).status_code == 400
            assert not await accepted(web, new["access_token"]) and broker.store.grants() == []

    asyncio.run(scenario())


@pytest.mark.parametrize("how", ["dashboard", "agent", "approver", "expiry"])
def test_a_connection_ends_at_once(home, how):  # noqa: F811
    async def scenario():
        async with running(home) as (broker, connect), browser(connect) as web:
            access.add(home / "approvers.yaml", "second", 90)
            client_id, _, r = await connected(web, home)
            token, refresh = r.json()["access_token"], r.json()["refresh_token"]
            assert await accepted(web, token)
            [grant] = broker.store.grants()
            if how == "dashboard":
                body = {"id": grant["id"]}
                assert (await web.post("/dashboard/api/connections", json=body, headers=UI)).status_code == 401
                await sign_in(web, tokens(home)["approver"])
                assert (await web.post("/dashboard/api/connections", json=body, headers=UI)).json()["ok"]
            elif how == "expiry":
                broker.store.save_grant({**grant, "expires": time.time() - 1})
            else:
                name = "assistant" if how == "agent" else "admin"
                assert cli.main([how, "revoke", name, "--home", str(home)]) == 0
                assert cli.main([how, "add", name, "--home", str(home)]) == 0  # re-adding must not revive it
            assert not await accepted(web, token)
            r = await trade(web, client_id, grant_type="refresh_token", refresh_token=refresh)
            assert r.status_code == 400

    asyncio.run(scenario())


def test_unsafe_registrations_and_wrong_servers_are_refused(home):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            for uri in ("http://app.example/cb", "javascript:alert(1)", "data:text/html,x"):
                assert (await register(web, redirect_uris=[uri])).status_code == 400, uri
            for uri in ("http://127.0.0.1:5000/cb", "cursor://anysphere.cursor-mcp/cb"):
                assert (await register(web, redirect_uris=[uri])).status_code == 201, uri
            client_id = (await register(web, client_name="<script>alert(1)</script>\u202e")).json()["client_id"]
            assert "error=invalid_target" in await consent_url(web, client_id, resource="https://other.example/mcp")
            page = (await web.get(await consent_url(web, client_id))).text
            assert "<script>" not in page and "&lt;script&gt;" in page and "\u202e" not in page

    asyncio.run(scenario())


def test_registrations_are_bounded_and_connected_apps_are_kept(tmp_path):
    store = StateStore(tmp_path / "s.db", tmp_path / "s.key")
    for i in range(5):
        store.save_client(f"c{i}", i, "{}")
    store.save_grant({"id": "g", "client_id": "c0"})
    assert store.room_for_client(5, older_than=10)
    assert store.load_client("c0") and not store.load_client("c1") and store.load_client("c2")
    assert not store.room_for_client(2, older_than=0)


@pytest.mark.parametrize("url,ok", [
    ("https://d.example", True), ("http://127.0.0.1:8200", True), ("http://localhost:1", True),
    ("http://d.example", False), ("https://d.example/path", False), ("ftp://d.example", False),
])
def test_the_public_address_must_be_safe_for_sign_in(url, ok):
    if ok:
        check_public_url(url)
    else:
        with pytest.raises(RuntimeError, match="DWARPAL_PUBLIC_URL"):
            check_public_url(url)
