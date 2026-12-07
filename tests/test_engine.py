"""The decision engine is pure: same input, same outcome; explanations name what would flip it."""

from dwarpal import engine, explain

TH = {"monitor": 0.25, "step_up": 0.5, "block": 0.8}


def fresh():
    return engine.new_input(TH, {"run": 0.3, "agent": 0.2, "agent_cap": 0.15})


def test_four_outcomes():
    inp = fresh()
    assert engine.evaluate(inp)[0] == "ALLOW"
    inp["signals"]["x"] = 0.3
    assert engine.evaluate(inp)[0] == "MONITOR"
    inp["signals"]["x"] = 0.6
    assert engine.evaluate(inp)[0] == "STEP_UP"
    inp["signals"]["x"] = 0.9
    assert engine.evaluate(inp)[0] == "BLOCK"
    inp = fresh()
    inp["hard"].append("policy.tool_denied.x")
    assert engine.evaluate(inp) == ("BLOCK", 1.0)


def test_floors_trust_lease_and_post_flag():
    inp = fresh()
    inp["floors"]["rule.x"] = "STEP_UP"
    inp["lease"] = -0.1
    assert engine.evaluate(inp)[0] == "STEP_UP"  # a discount never undercuts a policy floor
    inp = fresh()
    inp["signals"]["s"] = 0.2
    inp["trust_run"] = 0.0  # + 0.3
    assert engine.evaluate(inp)[0] == "STEP_UP"
    inp = fresh()
    inp["trust_agent"] = 0.0  # capped at +0.15: history alone never escalates a clean call
    assert engine.evaluate(inp)[0] == "ALLOW"
    inp["post_flag"] = True
    assert engine.evaluate(inp)[0] == "MONITOR"


def test_determinism_and_digest():
    inp = fresh()
    inp["signals"] = {"a": 0.4, "b": 0.7}
    assert engine.evaluate(inp) == engine.evaluate(dict(inp))
    assert engine.digest(inp) == engine.digest({**inp})


def test_counterfactuals_name_the_flipping_factor():
    inp = fresh()
    inp["signals"] = {"prov.injected_dest": 0.95}
    inp["floors"] = {"rule.email.external": "MONITOR"}
    cf = engine.counterfactuals(inp)
    assert cf["from"] == "BLOCK"
    assert any(s["factor"] == "signal:prov.injected_dest" and s["outcome"] == "MONITOR" for s in cf["singles"])
    assert cf["to_allow"][-1] in ("signal:prov.injected_dest", "floor:rule.email.external")
    text = explain.render("BLOCK", "finance", "send_email", inp, ["destination from injected text"], ["prov.injected_dest"])
    assert "Would be ALLOW if" in text["reason"] and "OWASP-LLM01" in " ".join(text["taxonomy"])
