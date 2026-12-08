"""Policy impact preview: replay recorded decisions under a candidate policy."""

import yaml

from dwarpal.cli import main
from dwarpal.preview import preview


def _traffic(env):
    env.call("finance", "read_document", {"doc_id": "D-1"})
    env.call("hr", "read_document", {"doc_id": "D-1"})
    env.call("finance", "search_documents", {"query": "travel"})
    env.call("cloudops", "set_bucket_acl", {"name": "public-site", "acl": "public-read"})
    env.call("finance", "list_invoices", token="forged")
    env.call("hr", "search_documents", {"query": "x"}, behalf="support")


def _candidate(env, tmp_path, edit):
    pol = yaml.safe_load(env.policy_path.read_text())
    edit(pol)
    path = tmp_path / "candidate.yaml"
    path.write_text(yaml.safe_dump(pol))
    return str(path)


def test_unchanged_policy_changes_nothing_and_reproduces_the_log(env, tmp_path):
    _traffic(env)
    rep = preview(str(env.audit.path), str(env.policy_path), str(env.policy_path), env.catalog)
    assert rep["records"] == 6 and rep["changed"] == 0
    assert rep["fidelity"] == {"reproduced": 6, "of": 6}


def test_preview_shows_which_decisions_a_policy_edit_would_change(env, tmp_path):
    _traffic(env)

    def edit(pol):
        pol["resource_acl"] = {"doc.D-1": {"allow_agents": ["hr"]}}  # tighter
        pol["agents"]["support"]["allow"].remove("search_documents")  # breaks the delegated call
        pol["rules"] = [r for r in pol["rules"] if r["id"] != "rule.storage.public"]  # looser

    log_before = env.audit.path.read_bytes()
    rep = preview(str(env.audit.path), _candidate(env, tmp_path, edit), str(env.policy_path), env.catalog)
    by_tool = {(c["agent"], c["tool"]): c for c in rep["changes"]}
    assert by_tool[("finance", "read_document")]["after"] == "BLOCK"
    assert "hard:policy.resource_acl.doc.D-1" in by_tool[("finance", "read_document")]["added"]
    assert ("hr", "read_document") not in by_tool  # hr is on the new ACL
    assert by_tool[("hr", "search_documents")]["after"] == "BLOCK"  # support no longer holds the tool
    acl = by_tool[("cloudops", "set_bucket_acl")]
    assert acl["before"] == "STEP_UP" and acl["after"] in ("ALLOW", "MONITOR")
    assert rep["stricter"] == 2 and rep["looser"] == 1
    assert rep["fidelity"]["reproduced"] == rep["records"]
    assert env.audit.path.read_bytes() == log_before  # a preview never touches the log


def test_cli_preview(env, tmp_path, capsys):
    _traffic(env)
    cand = _candidate(env, tmp_path, lambda pol: pol.update(resource_acl={"doc.D-1": {"allow_agents": ["hr"]}}))
    args = ["policy", "preview", cand, "--log", str(env.audit.path), "--current", str(env.policy_path),
            "--catalog", str(env.catalog_dir)]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "1 would change (1 stricter, 0 looser)" in out and "ALLOW -> BLOCK" in out
    assert "+hard:policy.resource_acl.doc.D-1" in out
    assert main([*args, "--fail-on-change"]) == 1
    assert main(["policy", "preview", str(env.policy_path), *args[3:], "--fail-on-change"]) == 0
