import pytest
import yaml

from dwarpal.policy import PolicyError, PolicyStore, validate


def test_repo_policy_is_valid(policy_path):
    pol = validate(yaml.safe_load(policy_path.read_text()))
    assert set(pol["agents"]) == {"finance", "hr", "cloudops", "secinv", "support"}
    ids = [r["id"] for r in pol["rules"]]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"agents": {"a": {"max_class": "Secret"}}},
        {"agents": {"a": {}}, "thresholds": {"monitor": 0.6, "step_up": 0.5, "block": 0.8}},
        {"agents": {"a": {}}, "rules": [{"id": "r", "action": "NOPE"}]},
        {"agents": {"a": {}}, "rules": [{"id": "r", "action": "BLOCK", "when": {"arg": "x", "matches": "("}}]},
    ],
)
def test_invalid_policies_are_rejected(bad):
    with pytest.raises(PolicyError):
        validate(bad)


def test_hot_reload_and_last_good_fallback(policy_path):
    events = []
    store = PolicyStore(str(policy_path), on_reload=events.append, check_interval=0)
    v1 = store.version
    pol = yaml.safe_load(policy_path.read_text())
    pol["thresholds"]["block"] = 0.85
    policy_path.write_text(yaml.safe_dump(pol))
    assert store.get()["thresholds"]["block"] == 0.85 and store.version != v1
    policy_path.write_text("thresholds: [broken")
    assert store.get()["thresholds"]["block"] == 0.85  # the last good policy stays
    assert events[-1]["ok"] is False and store.last_error
