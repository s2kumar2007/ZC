"""Glue between the Sentinel Sandbox broker kit and the Engine.

TODO(first task): open sentinel_sandbox.broker_kit and the template in
`sentinel broker --example ...`, then map its callbacks onto Engine:
    identity/token  -> authed flag (verify token <-> X-Sentinel-Agent, constant time)
    before tool call -> Engine.decide(run, agent, tool, args, authed)
    after tool call  -> Engine.inspect_output(run, agent, tool, text)
    on error         -> Engine.on_error(tool)
    STEP_UP          -> call $SENTINEL_APPROVER_URL (only for real step-ups)
Keep every sandbox value (URLs, paths, ids) in environment variables; never hard-code.
"""
import os
from .audit import AuditLog
from .engine import Engine
from .policy import PolicyStore

def build_engine() -> Engine:
    pol = PolicyStore(os.environ.get("DWARPAL_POLICY", "policies/acme.yaml"))
    audit = AuditLog(os.environ.get("DWARPAL_AUDIT", "audit/audit.jsonl"),
                     os.environ.get("DWARPAL_KEY", "audit/audit.key"))
    return Engine(pol, audit)
