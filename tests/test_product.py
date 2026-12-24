"""What a customer relies on: approvals, sign-in, watch mode, tokens, and state that survives a restart."""

import asyncio
import json
import sqlite3
import time

import httpx
import pytest
import yaml
from test_multiserver import call, home, running, servers_file, tokens  # noqa: F401  (fixtures)

from dwarpal import access, cli
from dwarpal.approvals import ApprovalQueue, Webhook, readable
from dwarpal.audit import iter_records, read_pubkeys, verify
from dwarpal.provenance import RunState
from dwarpal.server import lock_home
from dwarpal.store import StateStore, StoredVault

UI = {"x-dwarpal-ui": "1"}


def browser(connect):
    return httpx.AsyncClient(base_url=connect.url.removesuffix("/mcp"))


async def sign_in(web, token):
    return await web.post("/dashboard/login", data={"token": token})


async def pending(web, n=1):
    for _ in range(100):
        waiting = (await web.get("/dashboard/api/state")).json()["approvals"]
        if len(waiting) >= n:
            return waiting
        await asyncio.sleep(0.05)
    raise AssertionError("nothing is waiting for approval")


def edit_policy(home, **changes):  # noqa: F811
    path = home / "policy.yaml"
    path.write_text(yaml.safe_dump({**yaml.safe_load(path.read_text()), **changes}))


# ---------------------------------------------------------------- approvals

@pytest.mark.parametrize("approve", [True, False])
def test_a_person_decides_while_the_agent_waits(home, approve):  # noqa: F811
    async def scenario():
        async with running(home, wait=20) as (_, connect), connect() as client, browser(connect) as web:
            assert (await sign_in(web, tokens(home)["approver"])).status_code == 303
            waiting = asyncio.create_task(call(client, "notes__delete_note", {"id": "42"}))
            [ask] = await pending(web)
            assert ask["tool"] == "notes__delete_note" and '"42"' in ask["args"]
            body = {"id": ask["id"], "approve": approve}
            assert (await web.post("/dashboard/api/approvals", json=body, headers=UI)).json() == {"ok": True}
            assert (await web.post("/dashboard/api/approvals", json=body, headers=UI)).json() == {"ok": False}
            return await waiting

    _, text = asyncio.run(scenario())
    assert text.startswith("notes:delete_note") is approve
    log = str(home / "audit" / "audit.jsonl")
    assert any(r.get("approved_by") == "admin" and r["approved"] is approve for r in iter_records(log))
    assert verify(log, read_pubkeys(log), replay=True)[0]


def test_a_late_approval_covers_one_identical_call_only(home):  # noqa: F811
    async def scenario():
        async with running(home, wait=0.1) as (_, connect), connect() as client, browser(connect) as web:
            await sign_in(web, tokens(home)["approver"])
            assert "waiting for human approval" in (await call(client, "notes__delete_note", {"id": "1"}))[1]
            [ask] = await pending(web)
            await web.post("/dashboard/api/approvals", json={"id": ask["id"], "approve": True}, headers=UI)
            other = (await call(client, "notes__delete_note", {"id": "2"}))[1]
            first = (await call(client, "notes__delete_note", {"id": "1"}))[1]
            again = (await call(client, "notes__delete_note", {"id": "1"}))[1]
            return other, first, again

    other, first, again = asyncio.run(scenario())
    assert "waiting" in other and first.startswith("notes:delete_note") and "waiting" in again


def test_an_agent_cannot_approve_itself(home):  # noqa: F811
    async def scenario():
        async with running(home, wait=0.1) as (broker, connect), connect() as client, browser(connect) as web:
            await call(client, "notes__delete_note", {"id": "1"})
            body = {"id": broker.approvals.pending()[0]["id"], "approve": True}
            agent = tokens(home)["agent"]
            assert (await sign_in(web, agent)).status_code == 401
            bearer = {**UI, "Authorization": f"Bearer {agent}"}
            for method, path in (("GET", "state"), ("GET", "events"), ("GET", "policy"), ("POST", "verify"),
                                 ("POST", "policy/reload")):
                assert (await web.request(method, f"/dashboard/api/{path}", headers=bearer)).status_code == 401
            assert (await web.post("/dashboard/api/approvals", json=body, headers=bearer)).status_code == 401
            # signed in, but sent by another site's page: no custom header
            await sign_in(web, tokens(home)["approver"])
            assert (await web.post("/dashboard/api/approvals", json=body)).status_code == 401
            assert len(broker.approvals.pending()) == 1

    asyncio.run(scenario())


def test_revoking_an_approver_ends_their_session(home):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            reply = await sign_in(web, tokens(home)["approver"])
            assert "httponly" in reply.headers["set-cookie"].lower() and "strict" in reply.headers["set-cookie"].lower()
            before = (await web.get("/dashboard/api/state")).status_code
            assert cli.main(["approver", "revoke", "admin", "--home", str(home)]) == 0
            return before, (await web.get("/dashboard/api/state")).status_code

    assert asyncio.run(scenario()) == (200, 401)


def test_the_queue_is_bounded_and_forgets():
    async def scenario():
        told = []
        queue = ApprovalQueue(wait=0, keep=0.2, notify=told.append)
        info = {"agent": "a", "tool": "t", "risk": 0.5}
        outcomes = [(await queue.ask(str(i), info))[0] for i in range(30)]
        assert outcomes.count("waiting") == 25 and outcomes[-1] == "denied" and len(told) == 25
        await asyncio.sleep(0.25)
        assert queue.pending() == []

    asyncio.run(scenario())


def test_hidden_characters_are_shown_to_the_approver():
    assert "\\u202e" in readable({"to": "a\u202eb"}) and "नमस्ते" in readable({"x": "नमस्ते"})


# ---------------------------------------------------------------- watch mode and suggestions

def test_watch_mode_blocks_nothing_and_records_what_it_would_do(home):  # noqa: F811
    edit_policy(home, mode="watch")

    async def scenario():
        async with running(home) as (_, connect), connect() as client:
            for i in range(3):
                decision, text = await call(client, "notes__delete_note", {"id": str(i)})
                assert decision == "MONITOR" and text.startswith("notes:delete_note")
            await call(client, "notes__send_note", {"to": "a@b.example", "body": "hi"})
            card = (await call(client, "notes__get_card"))[1]
            async with browser(connect) as stranger:  # an unidentified caller is refused in every mode
                assert (await stranger.post("/mcp", json={})).status_code == 401
            return card

    assert asyncio.run(scenario()) == "card 4111 1111 1111 1111"  # not sealed
    log = str(home / "audit" / "audit.jsonl")
    calls = [r for r in iter_records(log) if r["kind"] == "tool_call" and r["tool"] == "notes__delete_note"]
    assert [(r["decision"], r["executed"], r["enforced"]) for r in calls] == [("STEP_UP", True, False)] * 3
    assert verify(log, read_pubkeys(log), replay=True)[0]


def test_suggest_loosens_only_what_was_used_cleanly(home, tmp_path, capsys):  # noqa: F811
    edit_policy(home, mode="watch")

    async def scenario():
        async with running(home) as (_, connect), connect() as client:
            for i in range(3):
                await call(client, "notes__delete_note", {"id": str(i)})
                await call(client, "notes__send_note", {"to": "a@b.example", "body": "hi"})
            await call(client, "wiki__delete_note", {"id": "1"})

    asyncio.run(scenario())
    out = tmp_path / "suggested.yaml"
    before = (home / "policy.yaml").read_text()
    assert cli.main(["suggest", "--home", str(home), "--write", str(out)]) == 0
    agent = yaml.safe_load(out.read_text())["agents"]["assistant"]
    assert "notes__delete_note" in agent["allow"] and "notes__delete_note" not in agent["step_up"]
    assert {"notes__send_note", "wiki__delete_note"} <= set(agent["step_up"])  # sends data out; seen once
    assert (home / "policy.yaml").read_text() == before
    capsys.readouterr()
    assert cli.main(["policy", "preview", str(out), "--log", str(home / "audit" / "audit.jsonl"),
                     "--current", str(home / "policy.yaml"), "--catalog", str(home / "catalog"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["changed"] == 3


# ---------------------------------------------------------------- tokens

def test_tokens_are_rotated_revoked_and_expire_while_running(home, capsys):  # noqa: F811
    agents = home / "catalog" / "agents.yaml"

    async def works(connect, token, agent="assistant"):
        async with browser(connect) as web:
            if (await web.post("/mcp", json={}, headers={"Authorization": f"Bearer {token}"})).status_code == 401:
                return False
        async with connect(token, agent=agent) as client:
            return (await call(client, "notes__read_note"))[0] != "BLOCK"

    async def scenario():
        async with running(home) as (_, connect):
            old = tokens(home)["agent"]
            assert await works(connect, old)
            new = access.add(agents, "assistant", 90, replace=True)
            assert not await works(connect, old) and await works(connect, new)
            other = access.add(agents, "second", 90)
            assert await works(connect, other, "second") and not await works(connect, other, "assistant")
            for expiry in ("2020-01-01", "soon"):  # past, and unreadable
                data = access.load(agents)
                data["second"]["expires"] = expiry
                access.save(agents, data)
                assert not await works(connect, other, "second")
            access.revoke(agents, "assistant")
            assert not await works(connect, new)

    asyncio.run(scenario())
    assert cli.main(["agent", "list", "--home", str(home)]) == 0
    assert "EXPIRED" in capsys.readouterr().out
    assert cli.main(["agent", "add", "second", "--home", str(home)]) == 2  # never silently replaced


# ---------------------------------------------------------------- restart

def test_a_run_and_its_sealed_values_survive_a_restart(home):  # noqa: F811
    edit_policy(home, agents={"assistant": {
        "allow": ["notes__get_card", "notes__delete_note"], "sinks": {"card": {"notes__delete_note": "allow"}}}})

    async def session(work):
        async with running(home) as (broker, connect), connect(run="job-1") as client:
            return await work(broker, client)

    async def first(broker, client):
        text = (await call(client, "notes__get_card"))[1]
        assert "4111 1111" not in text
        return text[text.index("⟦", text.index("card ")):text.rindex("⟧") + 1]

    async def second(broker, client):
        await call(client, "notes__delete_note", {"id": handle})
        return broker.runs["job-1"]

    handle = asyncio.run(session(first))
    st = asyncio.run(session(second))
    assert st.calls == 2 and st.exposed
    raw = (home / "state.db").read_bytes() + (home / "state.db-wal").read_bytes() if (
        home / "state.db-wal").exists() else (home / "state.db").read_bytes()
    assert b"4111" not in raw  # encrypted at rest
    last = [r for r in iter_records(str(home / "audit" / "audit.jsonl")) if r["tool"] == "notes__delete_note"][-1]
    assert last["executed"] and last["notes"]["args_rewritten"] == ["<handles>"]


def test_a_tool_changed_while_the_broker_was_off_needs_acceptance(home, tmp_path):  # noqa: F811
    async def scenario():
        async with running(home) as (_, connect), connect() as client:
            assert (await call(client, "notes__read_note"))[0] == "ALLOW"
        (tmp_path / "notes" / "changed").touch()
        async with running(home) as (_, connect), connect() as client, browser(connect) as web:
            assert (await call(client, "notes__read_note"))[0] == "BLOCK"
            await sign_in(web, tokens(home)["approver"])
            [tool] = (await web.get("/dashboard/api/state")).json()["changed_tools"]
            assert "Read a note." in tool["old"] and "Read a different note." in tool["new"]
            stale = {"tool": tool["tool"], "digest": "0" * 64}
            assert not (await web.post("/dashboard/api/tools", json=stale, headers=UI)).json()["ok"]
            good = {"tool": tool["tool"], "digest": tool["digest"]}
            assert (await web.post("/dashboard/api/tools", json=good, headers=UI)).json()["ok"]
            assert (await call(client, "notes__read_note"))[0] == "ALLOW"
        async with running(home) as (_, connect), connect() as client:  # and the acceptance is remembered
            assert (await call(client, "notes__read_note"))[0] == "ALLOW"

    asyncio.run(scenario())


def test_the_store_round_trips_every_field_and_detects_tampering(tmp_path):
    store = StateStore(tmp_path / "s.db", tmp_path / "s.key")
    st = RunState("r", "a", exposed=True, trusted={"id:1"}, sensitive={"x": 3}, sensitive_shingles={2**63: 2},
                  records_read={2: 5}, history=[["t", "read", 1]], last_seen=time.time())
    store.save_run("r", st)
    assert store.load_run("r") == st
    vault = StoredVault(store)
    handle = vault.handle("r", "4111111111111111", "card")
    assert StoredVault(store).get(handle[4:14], "r").value == "4111111111111111"
    store.save_run("other", st)
    with sqlite3.connect(tmp_path / "s.db") as db:  # move one run's history onto another
        db.execute("UPDATE runs SET data=(SELECT data FROM runs WHERE run='other') WHERE run='r'")
    with pytest.raises(RuntimeError, match="changed"):
        store.load_run("r")
    store.purge(time.time() + 1)
    assert store.load_run("other") is None and store.load_sealed() == {}
    assert (tmp_path / "s.key").stat().st_mode & 0o077 == 0


# ---------------------------------------------------------------- deployment

def test_only_the_configured_public_name_is_served(home, monkeypatch):  # noqa: F811
    monkeypatch.setenv("DWARPAL_PUBLIC_URL", "https://dwarpal.corp.example/")

    async def scenario():
        async with running(home) as (_, connect), browser(connect) as web:
            async def status(host):
                return (await web.post("/mcp", json={}, headers={
                    "Host": host, "Authorization": f"Bearer {tokens(home)['agent']}"})).status_code
            reply = await sign_in(web, tokens(home)["approver"])
            return await status("dwarpal.corp.example"), await status("evil.example"), reply.headers["set-cookie"]

    good, bad, cookie = asyncio.run(scenario())
    assert good != 421 and bad == 421 and "secure" in cookie.lower()


def test_an_alert_names_the_call_but_not_its_arguments():
    received = []

    async def receiver(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        size = int(next(h.split(b":")[1] for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")))
        received.append(json.loads(await reader.readexactly(size)))
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def scenario():
        async with await asyncio.start_server(receiver, "127.0.0.1", 0) as srv:
            port = srv.sockets[0].getsockname()[1]
            alert = Webhook(f"http://127.0.0.1:{port}/hook", "https://dwarpal.corp.example/dashboard")
            queue = ApprovalQueue(wait=0, notify=alert)
            await queue.ask("d", {"agent": "bot", "tool": "pay<!channel>", "risk": 0.5, "args": "salary 151000"})
            await asyncio.gather(*alert._tasks)

    asyncio.run(scenario())
    text = received[0]["text"]
    assert "bot" in text and "https://dwarpal.corp.example/dashboard" in text
    assert "151000" not in text and "<!channel>" not in text


def test_a_second_broker_cannot_share_a_home(home):  # noqa: F811
    pytest.importorskip("fcntl")
    held = lock_home(str(home))
    with pytest.raises(RuntimeError, match="already running"):
        lock_home(str(home))
    held.close()
    lock_home(str(home)).close()
