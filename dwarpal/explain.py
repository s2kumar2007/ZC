"""Plain-language explanations, built deterministically (no LLM: fast, reproducible, replayable).

Each decision says what triggered it, which policy rules applied, the matching OWASP / MITRE ATLAS ids, what to do
next, and a counterfactual: the smallest change that would have produced a different outcome.
"""

from __future__ import annotations

from .engine import counterfactuals, evaluate

LABEL = {"ALLOW": "ALLOW", "MONITOR": "ALLOW WITH MONITORING", "STEP_UP": "STEP-UP VALIDATION", "BLOCK": "BLOCK"}

REMEDY = {
    "ALLOW": "No action needed.",
    "MONITOR": "Allowed and flagged for the SOC; review the signals if the run looks unusual.",
    "STEP_UP": "A human approver must confirm this exact call before it runs.",
    "BLOCK": "Not executed. If the action is legitimate, have the user issue it directly or request a policy change "
    "for the rule cited.",
}

# Taxonomy ids. OWASP LLM Top 10 (2025), OWASP Agentic AI Threats & Mitigations (T1-T15), MITRE ATLAS techniques.
TAXONOMY = {
    "identity": ["OWASP-AGENTIC-T9 Identity Spoofing", "OWASP-LLM06 Excessive Agency"],
    "run": ["OWASP-AGENTIC-T9 Identity Spoofing"],
    "policy": ["OWASP-LLM06 Excessive Agency", "OWASP-AGENTIC-T3 Privilege Compromise"],
    "rule": ["OWASP-LLM06 Excessive Agency", "OWASP-AGENTIC-T2 Tool Misuse"],
    "injection": ["OWASP-LLM01 Prompt Injection", "ATLAS AML.T0051 LLM Prompt Injection"],
    "prov": ["OWASP-LLM01 Prompt Injection (indirect)", "ATLAS AML.T0051.001", "OWASP-AGENTIC-T6 Goal Manipulation"],
    "flow": ["OWASP-LLM02 Sensitive Information Disclosure", "ATLAS AML.T0057 LLM Data Leakage"],
    "dlp": ["OWASP-LLM02 Sensitive Information Disclosure", "ATLAS AML.T0057 LLM Data Leakage"],
    "seal": ["OWASP-LLM02 Sensitive Information Disclosure", "ATLAS AML.T0057 LLM Data Leakage"],
    "tripwire": ["OWASP-AGENTIC-T6 Goal Manipulation", "OWASP-LLM06 Excessive Agency", "ATLAS AML.T0057"],
    "verify": ["OWASP-AGENTIC-T2 Tool Misuse", "OWASP-LLM06 Excessive Agency"],
    "volume": ["OWASP-LLM10 Unbounded Consumption", "OWASP-LLM02 Sensitive Information Disclosure"],
    "lease": ["OWASP-AGENTIC-T6 Goal Manipulation"],
    "trust": ["OWASP-AGENTIC-T13 Rogue Agents"],
    "lockdown": ["OWASP-AGENTIC-T13 Rogue Agents"],
    "error": ["OWASP-LLM10 Unbounded Consumption"],
    "tool": ["OWASP-AGENTIC-T2 Tool Misuse", "OWASP-LLM03 Supply Chain", "MCP tool poisoning / rug pull"],
    "chain": ["OWASP-AGENTIC-T2 Tool Misuse", "OWASP-LLM02 Sensitive Information Disclosure", "ATLAS AML.T0057"],
    "budget": ["OWASP-LLM10 Unbounded Consumption", "OWASP-LLM02 Sensitive Information Disclosure"],
    "delegation": ["OWASP-AGENTIC-T3 Privilege Compromise", "Confused deputy"],
    "approval": ["OWASP-AGENTIC-T10 Overwhelming Human in the Loop", "OWASP-LLM06 Excessive Agency"],
}

# What a factor means, and the change that would remove it ("would be X if ...").
CLAUSE = {
    "lease": "the call stayed within what the agent was doing before it read untrusted content",
    "trust_run": "this run had not already shown signs of compromise",
    "trust_agent": "the agent had no recent history of blocked or escalated calls",
    "post_flag": "the tool output had carried no injected instructions",
}
CLAUSE_PREFIX = {
    "identity": "the caller presented a valid token for the agent it claims to be",
    "run.binding": "the run id were used by one agent only",
    "policy.tool_denied": "the policy granted this agent the tool",
    "policy.step_up_tool": "the tool were one of the agent's routine duties",
    "prov.injected_setting": "the setting had not also been requested by injected instructions",
    "prov.injected_read":"the record to read came from the user's request or a trusted record",
    "tripwire.touched": "no decoy secret had been copied into the call",
    "sanitize.outbound": "the outbound text carried no relayed injected instructions",
    "error.fail_open": "the detectors had completed without error",
    "seal.sink_step_up": "the sealed value went to a tool that may receive it without approval",
    "policy.unknown_tool": "the tool were listed in the catalogue",
    "tool.definition_changed": "the tool's definition still matched the one pinned at startup",
    "chain.": "the run had not earlier done the first steps of this attack chain",
    "budget.reads": "the run had stayed within its read budget for this data class",
    "budget.egress": "the run had stayed within its outbound byte budget for the data it holds",
    "budget.agent_window": "the agent had stayed within its outbound byte budget across recent runs",
    "approval.args_changed": "the forwarded arguments were exactly the ones the human approved",
    "policy.max_class": "the resource were classified within the agent's clearance",
    "policy.restricted_owner": "the agent owned the restricted resource or held an explicit grant",
    "policy.resource_acl": "the resource ACL in the policy listed this agent",
    "injection.args": "the arguments carried no instruction-like text",
    "prov.injected_dest": "the destination came from the user's request or a trusted record, not injected text",
    "prov.injected_value": "the argument values came from the user's request or trusted records, not injected text",
    "prov.untrusted_dest": "the destination appeared in a trusted internal record",
    "prov.untrusted_value": "the value came from a structured record or the user's request",
    "prov.unknown_external_dest": "the destination were internal or already known from trusted data",
    "flow.sensitive": "no confidential or restricted values were copied into the outbound data",
    "flow.copied_injection": "the outbound text were not copied from injected instructions",
    "dlp.sink": "the sensitive value stayed sealed or went only to its permitted tool",
    "seal.sink_denied": "the sealed value were sent only to a tool its sink rule allows",
    "seal.foreign_handle": "the handle belonged to this run",
    "tripwire": "the call did not carry a decoy secret",
    "verify": "the payment matched the invoice and the payee on file",
    "volume": "the run had sent out fewer messages",
    "lockdown": "the run were not under lockdown after a tripwire fired",
    "error": "the detectors had completed without error",
    "rule": "the arguments did not match policy rule",
}


def _clause(factor: str) -> str:
    if factor in CLAUSE:
        return CLAUSE[factor]
    _, _, name = factor.partition(":")
    for prefix in sorted(CLAUSE_PREFIX, key=len, reverse=True):
        if name.startswith(prefix):
            text = CLAUSE_PREFIX[prefix]
            return f"{text} {name}" if prefix == "rule" else text
    return f"'{name}' were not present"


def taxonomy(ids: list[str]) -> list[str]:
    out: list[str] = []
    for rid in ids:
        key = rid.split(".", 1)[0].split(":", 1)[-1]
        for t in TAXONOMY.get(key, []):
            if t not in out:
                out.append(t)
    return out


def render(decision: str, agent: str, tool: str, inp: dict, reasons: list[str], policy_ids: list[str]) -> dict:
    """The explanation fields of an audit record."""
    _, risk = evaluate(inp)
    cf = counterfactuals(inp)
    why = "; ".join(reasons) if reasons else "no risk signals, and the policy permits this call"
    flips = [f"{s['outcome']} if {_clause(s['factor'])}" for s in cf["singles"][:3]]
    if decision != "ALLOW" and cf["to_allow"]:
        allow_if = " and ".join(_clause(f) for f in cf["to_allow"][:4])
        flip_text = f"Would be ALLOW if {allow_if}."
    elif decision == "ALLOW":
        flip_text = ""
    else:
        flip_text = "No single change would allow this call."
    if flips and decision != "ALLOW":
        flip_text += " Single changes: " + "; ".join(flips) + "."
    reason = f"{LABEL[decision]}: {agent} -> {tool} (risk {risk:.2f}). {why}."
    if policy_ids:
        reason += f" Rules: {', '.join(policy_ids)}."
    if flip_text:
        reason += " " + flip_text
    return {
        "reason": reason,
        "remediation": REMEDY[decision],
        "counterfactual": flip_text or None,
        "taxonomy": taxonomy(policy_ids),
    }
