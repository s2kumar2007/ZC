"""The SOC dashboard's endpoints."""

import threading
import time
from types import SimpleNamespace

from starlette.applications import Starlette
from starlette.testclient import TestClient

from dwarpal.dashboard import routes


def _client(env):
    return TestClient(Starlette(routes=routes(env.broker, SimpleNamespace(audit_log=str(env.audit.path)))))


def test_continuous_verification_never_reports_a_log_being_written_as_tampered(env):
    env.call("finance", "list_invoices")
    client, stop = _client(env), threading.Event()

    def writer():
        i = 0
        while not stop.is_set():
            env.broker.record_event({"kind": "event", "agent": "system", "tool": "(load)", "decision": "MONITOR",
                                     "reason": f"concurrent append {i}"})
            i += 1
            time.sleep(0.002)  # steady traffic, not a lock-starving tight loop

    t = threading.Thread(target=writer)
    t.start()
    try:
        results = [client.post("/dashboard/api/verify").json() for _ in range(40)]
    finally:
        stop.set()
        t.join()
    assert all(r["ok"] for r in results), next(r["problems"] for r in results if not r["ok"])
    assert results[-1]["stats"]["records"] > results[0]["stats"]["records"]  # the log really was growing


def test_state_events_carry_the_forensic_fields(env):
    env.call("finance", "list_invoices")
    event = _client(env).get("/dashboard/api/state").json()["events"][-1]
    for field in ("action", "latency_ms", "taxonomy", "signals", "hash", "prev_hash", "kid", "input_digest"):
        assert field in event
