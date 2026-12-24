"""The broker's upstream connection survives a dropped tool-server connection (seen in a long live run)."""

import asyncio
import contextlib

import pytest

from dwarpal import server


class _FakeClient:
    """Stands in for mcp.Client: the first connection dies shortly after opening, like a reset socket."""

    opened = 0

    def __init__(self, transport) -> None:
        self.n = None

    async def __aenter__(self):
        _FakeClient.opened += 1
        self.n = _FakeClient.opened
        self._dying = asyncio.current_task()
        if self.n == 1:
            asyncio.get_running_loop().call_later(0.05, self._dying.cancel)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.n == 1:
            raise ExceptionGroup("unhandled errors in a TaskGroup", [ConnectionError("peer closed connection")])
        return False

    async def call_tool(self, tool, args, meta=None):
        return f"conn{self.n}:{tool}"

    async def list_tools(self, cursor=None, cache_mode="use"):
        assert cache_mode == "bypass"  # a tool server must not be able to hide a change behind its cache lifetime
        return f"conn{self.n}:tools"


@pytest.fixture
def fake_transport(monkeypatch):
    _FakeClient.opened = 0
    monkeypatch.setattr(server, "Client", _FakeClient)
    monkeypatch.setattr(server, "streamable_http_client", lambda url, http_client=None: contextlib.nullcontext())
    monkeypatch.setattr(server, "create_mcp_http_client", lambda headers=None: None)


def test_upstream_reconnects_after_the_connection_dies(fake_transport):
    async def scenario():
        up = server.Upstream("http://tools.test/mcp", "token", call_timeout=5)
        await up.start(wait=5)
        for _ in range(100):  # the first connection dies; the supervisor opens a second one
            if _FakeClient.opened >= 2 and up.client is not None:
                break
            await asyncio.sleep(0.02)
        result = await up.call_tool("list_invoices", {}, {})
        await up.stop()
        return result, up.reconnects

    result, reconnects = asyncio.run(scenario())
    assert result == "conn2:list_invoices"
    assert reconnects == 1


def test_a_call_waits_for_the_connection_instead_of_crashing(fake_transport):
    async def scenario():
        up = server.Upstream("http://tools.test/mcp", "token", call_timeout=5)
        await up.start(wait=5)
        await asyncio.sleep(0.06)  # inside the gap between the dead connection and the new one
        result = await up.list_tools()
        await up.stop()
        return result

    assert asyncio.run(scenario()).startswith("conn2")
