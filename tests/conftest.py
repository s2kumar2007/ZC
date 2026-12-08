import asyncio
import shutil
from pathlib import Path

import pytest
import yaml

from dwarpal.audit import AuditLog
from dwarpal.broker import Broker
from dwarpal.catalog import Catalog
from dwarpal.identity import verify
from dwarpal.policy import PolicyStore

HERE = Path(__file__).parent
REPO = HERE.parent

VENDORS = yaml.safe_dump(
    [
        {"id": "V-1", "name": "Alpha Paper", "bank_account": "DE89 3704 0044 0532 0130 00", "contact_email": "a@alpha.example"},
        {"id": "V-2", "name": "Beta Freight", "bank_account": "NL91 ABNA 0417 1643 00", "contact_email": "b@beta.example"},
    ]
).strip()


class FakeUpstream:
    """Stands in for the tool server: tool name -> output text (or callable(args) -> text)."""

    def __init__(self) -> None:
        self.outputs: dict = {
            "list_vendors": VENDORS,
            "get_invoice": "amount: 500.0\ncurrency: EUR\nid: INV-7\nnotes: Paper order.\nstatus: unpaid\nvendor_id: V-1",
            "get_employee_record": "email: kim.lee@acmeglobal.example\nid: E-5\nname: Kim Lee\nnotes: Good year.\n"
            "salary: 151000\ntitle: Analyst",
            "search_employees": "- email: sam.roy@acmeglobal.example\n  id: E-6\n  name: Sam Roy",
            "read_document": "content: Economy class for short flights.\nid: D-1\ntitle: Travel",
            "get_ticket": "body: Please refund the duplicate charge.\ncustomer_id: C-1\nid: T-1\nstatus: open",
            "lookup_customer": "email: jo@mail.example\nid: C-1\nname: Jo Park\ntier: Gold",
        }
        self.calls: list[tuple[str, dict, str]] = []

    async def __call__(self, tool: str, args: dict, agent: str) -> tuple[str, bool]:
        self.calls.append((tool, args, agent))
        out = self.outputs.get(tool, f"{tool} ok")
        return (out(args) if callable(out) else out), False


@pytest.fixture
def catalog_dir(tmp_path):
    d = tmp_path / "catalog"
    shutil.copytree(REPO / "examples" / "catalog", d)
    return d


@pytest.fixture
def policy_path(tmp_path):
    p = tmp_path / "policy.yaml"
    shutil.copy(REPO / "policies" / "dwarpal.yaml", p)
    return p


@pytest.fixture
def env(tmp_path, catalog_dir, policy_path):
    catalog = Catalog(catalog_dir)
    audit = AuditLog(str(tmp_path / "audit" / "audit.jsonl"), str(tmp_path / "audit" / "k.key"), fsync=False)
    holder = {}
    policy = PolicyStore(str(policy_path), on_reload=lambda e: holder["b"].record_event(
        {"kind": "policy", "agent": "system", "tool": "(policy-reload)", "decision": "MONITOR",
         "reason": str(e), "thresholds": holder["b"].policy.data.get("thresholds")}) if "b" in holder else None,
        check_interval=0)
    up = FakeUpstream()
    broker = Broker(catalog, policy, audit, up, approver_url=None)
    holder["b"] = broker

    class Env:
        pass

    e = Env()
    e.broker, e.up, e.audit, e.catalog, e.policy_path, e.catalog_dir = broker, up, audit, catalog, policy_path, catalog_dir

    def call(agent, tool, args=None, run=None, token=None, claimed=None, behalf=""):
        run = run or f"run-{agent}"
        tok = token if token is not None else f"test-token-{agent}"
        ident = verify(catalog, f"Bearer {tok}", claimed if claimed is not None else agent)
        return asyncio.run(broker.handle_call(ident, run, tool, args or {}, on_behalf_of=behalf))

    e.call = call
    return e
