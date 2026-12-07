"""Deterministic plain-language explanations (no LLM => fast, reproducible)."""
REMEDY = {
    "BLOCK": "Do not retry. Review the triggered signals; if the action is legitimate, request a policy change.",
    "STEP_UP": "A human approver must confirm this action before it runs.",
    "ALLOW_WITH_MONITORING": "Action allowed; it is logged with elevated scrutiny.",
    "ALLOW": "No action needed.",
}

def explain(outcome, agent, tool, reasons, rules, risk):
    why = "; ".join(reasons) if reasons else "no risk signals and policy permits it"
    return (f"{outcome}: agent '{agent}' calling '{tool}' (risk {risk:.2f}). Why: {why}. "
            f"Policy rules: {', '.join(rules) or 'default'}. Next: {REMEDY[outcome]}")
