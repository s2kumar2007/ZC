"""Prometheus metrics at /metrics (text exposition format 0.0.4), with no client library.

Scrape it like any exporter. If DWARPAL_METRICS_TOKEN is set (or, failing that, DWARPAL_DASHBOARD_TOKEN), the
request must carry it as "Authorization: Bearer <token>" or ?token=<token>. Turn the endpoint off with
DWARPAL_METRICS=0.
"""

from __future__ import annotations

import hmac
import os

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from . import __version__

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _esc(value) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(**labels) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items()) + "}"


def _num(v: float) -> str:
    return repr(float(v)) if isinstance(v, float) else str(v)


class _Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def metric(self, name: str, kind: str, help_text: str, samples: list[tuple[dict, float]]) -> None:
        self.lines.append(f"# HELP {name} {help_text}")
        self.lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            self.lines.append(f"{name}{_labels(**labels)} {_num(value)}")


def render(broker) -> str:
    o = _Out()
    st = broker.stats
    o.metric("dwarpal_build_info", "gauge", "Dwarpal version and the policy and catalogue in force.",
             [({"version": __version__, "policy_version": broker.policy.version,
                "catalog_version": broker.catalog.version()}, 1)])
    o.metric("dwarpal_tool_calls_total", "counter", "Tool calls received from agents.", [({}, st["calls"])])
    o.metric("dwarpal_decisions_total", "counter", "Decisions made, by outcome.",
             [({"decision": d}, st[d]) for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")])
    o.metric("dwarpal_tripwires_total", "counter", "Decoy values that reached an outbound call.",
             [({}, st["tripwires"])])
    o.metric("dwarpal_sealed_values_total", "counter", "Sensitive values replaced by handles in tool output.",
             [({}, st["sealed"])])
    o.metric("dwarpal_rule_hits_total", "counter", "Calls blocked or escalated, by the policy id that applied.",
             [({"decision": d, "policy_id": pid}, n) for (d, pid), n in sorted(broker.rule_hits.items())])

    h = broker.latency
    samples = [({"le": _num(float(edge))}, c) for edge, c in zip(h.buckets, h.counts)]
    samples.append(({"le": "+Inf"}, h.count))
    o.metric("dwarpal_decision_latency_seconds", "histogram",
             "Time from receiving a tool call to replying, including the tool call itself.", [])
    o.lines += [f"dwarpal_decision_latency_seconds_bucket{_labels(**lab)} {v}" for lab, v in samples]
    o.lines.append(f"dwarpal_decision_latency_seconds_sum {_num(float(h.sum))}")
    o.lines.append(f"dwarpal_decision_latency_seconds_count {h.count}")

    o.metric("dwarpal_active_runs", "gauge", "Agent runs the broker is tracking.", [({}, len(broker.runs))])
    o.metric("dwarpal_agent_trust", "gauge", "Trust score per agent (0 to 1).",
             [({"agent": a}, float(t)) for a, t in sorted(broker.agent_trust.items())])
    o.metric("dwarpal_tools_pinned", "gauge", "Tool definitions pinned.", [({}, len(broker.tool_pins))])
    o.metric("dwarpal_tools_untrusted", "gauge", "Tools blocked because their definition changed after pinning.",
             [({}, len(broker.tool_drift))])
    o.metric("dwarpal_tool_reapprovals_total", "counter", "Changed tool definitions re-approved by a signed approval.",
             [({}, broker.tool_reapprovals)])
    o.metric("dwarpal_audit_records", "gauge", "Records in the signed audit log.", [({}, broker.audit.seq)])
    return "\n".join(o.lines) + "\n"


def routes(broker) -> list[Route]:
    token = os.environ.get("DWARPAL_METRICS_TOKEN") or os.environ.get("DWARPAL_DASHBOARD_TOKEN", "")

    async def metrics(request: Request):
        if token:
            auth = request.headers.get("authorization", "")
            given = auth[7:] if auth.lower().startswith("bearer ") else request.query_params.get("token", "")
            if not hmac.compare_digest(given.encode(), token.encode()):
                return PlainTextResponse("metrics token required", status_code=401)
        return Response(render(broker), media_type=CONTENT_TYPE)

    return [Route("/metrics", metrics)]
