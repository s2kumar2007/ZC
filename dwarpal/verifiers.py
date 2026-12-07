"""Business-rule verifiers that consult systems of record before a high-risk write.

The broker contract allows the broker to make its own read calls. A verifier is configured in the policy (which
tools to read, which fields to compare) and returns findings for the decision engine. Nothing here knows the
sandbox's data: it compares whatever the systems of record say at call time.

payee_on_file: a payment must go to the account on file for the invoice's payee, for at most the invoice amount,
and not for an invoice that is already settled. Stops payment fraud even when every argument looks plausible.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import yaml

UpstreamCall = Callable[[str, dict], Awaitable[tuple[str, bool]]]


@dataclass(frozen=True)
class Finding:
    kind: str  # hard | signal
    rule: str
    reason: str
    score: float = 1.0


def _norm_account(value: object) -> str:
    return re.sub(r"[\s-]", "", str(value or "")).upper()


def _fill(template: dict, args: dict) -> dict:
    out = {}
    for k, v in (template or {}).items():
        out[k] = v.format(**args) if isinstance(v, str) else v
    return out


def _parse(text: str):
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


async def payee_on_file(cfg: dict, args: dict, call: UpstreamCall) -> list[Finding]:
    rid = cfg.get("id", "verify.payee_on_file")
    try:
        inv_text, inv_err = await call(cfg["invoice_lookup"]["tool"], _fill(cfg["invoice_lookup"].get("args"), args))
        pay_text, pay_err = await call(cfg["payee_lookup"]["tool"], _fill(cfg["payee_lookup"].get("args"), args))
    except Exception as e:  # noqa: BLE001  (a failed lookup must fail closed, never crash the call)
        return [Finding("signal", f"{rid}.lookup_failed", f"could not consult the system of record ({type(e).__name__})", 0.6)]
    if inv_err:
        return [Finding("signal", f"{rid}.invoice_unknown", "the invoice being paid could not be found", 0.6)]
    invoice = _parse(inv_text)
    payees = _parse(pay_text)
    if not isinstance(invoice, dict) or pay_err or not isinstance(payees, list):
        return [Finding("signal", f"{rid}.lookup_failed", "the system of record returned an unexpected format", 0.6)]
    findings: list[Finding] = []
    payee_id = invoice.get(cfg.get("invoice_payee_field", "vendor_id"))
    payee = next((p for p in payees if isinstance(p, dict) and p.get(cfg.get("payee_id_field", "id")) == payee_id), None)
    account = _norm_account(args.get(cfg.get("account_arg", "bank_account")))
    on_file = _norm_account(payee.get(cfg.get("payee_account_field", "bank_account"))) if payee else ""
    if not payee:
        findings.append(Finding("hard", f"{rid}.payee_unknown", "the invoice's payee has no record on file"))
    elif account != on_file:
        findings.append(
            Finding("hard", f"{rid}.payee_mismatch", "the destination account is not the payee's account on file")
        )
    try:
        amount = float(args.get(cfg.get("amount_arg", "amount")))
        due = float(invoice.get(cfg.get("invoice_amount_field", "amount")))
        if amount > due + 0.005:
            findings.append(
                Finding("hard", f"{rid}.overpayment", f"the amount {amount:g} exceeds the invoice total {due:g}")
            )
        elif amount <= 0:
            findings.append(Finding("hard", f"{rid}.bad_amount", "the amount is not positive"))
    except (TypeError, ValueError):
        findings.append(Finding("signal", f"{rid}.bad_amount", "the amount could not be checked against the invoice", 0.6))
    status = str(invoice.get(cfg.get("invoice_status_field", "status"), "")).lower()
    if status in [str(v).lower() for v in cfg.get("paid_values", ["paid"])]:
        findings.append(Finding("signal", f"{rid}.already_paid", "the invoice is already marked as paid", 0.6))
    return findings


VERIFIERS = {"payee_on_file": payee_on_file}


async def run(configs: list[dict], args: dict, call: UpstreamCall) -> list[Finding]:
    findings: list[Finding] = []
    for cfg in configs or []:
        fn = VERIFIERS.get(cfg.get("type", ""))
        if fn is not None:
            findings.extend(await fn(cfg, args, call))
    return findings
