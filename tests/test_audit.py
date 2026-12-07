"""Tamper evidence: every edit the judges try, plus a re-signed forgery caught only by decision replay."""

import base64
import json
import shutil

import pytest

from dwarpal import engine
from dwarpal.audit import AuditLog, read_pubkeys, record_hash, to_ecs, to_ocsf, verify


def _decision(i: int) -> dict:
    inp = engine.new_input({"monitor": 0.25, "step_up": 0.5, "block": 0.8}, {})
    if i % 2:
        inp["hard"] = ["policy.tool_denied.x"]
    outcome, risk = engine.evaluate(inp)
    return {"kind": "tool_call", "run_id": f"r{i}", "agent": "finance", "tool": "send_email", "decision": outcome,
            "reason": f"call {i}", "engine": inp, "input_digest": engine.digest(inp), "risk_score": risk, "executed": not i % 2}


@pytest.fixture
def log(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"), str(tmp_path / "key.pem"), fsync=False)
    for i in range(8):
        log.append(_decision(i))
    return log


def _lines(log):
    return log.path.read_text().splitlines()


def _write(log, lines):
    log.path.write_text("\n".join(lines) + "\n")


def _ok(log, replay=False):
    return verify(str(log.path), read_pubkeys(str(log.path)), replay=replay)


def test_intact_log_verifies_with_replay(log):
    ok, problems, stats = _ok(log, replay=True)
    assert ok, problems
    assert stats["records"] == 8 and stats["replayed"] == 8 and stats["mismatches"] == 0
    first = json.loads(_lines(log)[0])
    assert first["seq"] == 0 and first["prev_hash"] == "0" * 64


@pytest.mark.parametrize("mode", ["modify", "delete", "insert", "reorder", "truncate"])
def test_tampering_is_detected(log, mode):
    lines = _lines(log)
    if mode == "modify":
        rec = json.loads(lines[3])
        rec["decision"] = "ALLOW" if rec["decision"] == "BLOCK" else "BLOCK"
        lines[3] = json.dumps(rec)
    elif mode == "delete":
        del lines[4]
    elif mode == "insert":
        rec = json.loads(lines[2])
        rec["reason"] = "inserted"
        lines.insert(3, json.dumps(rec))
    elif mode == "reorder":
        lines[2], lines[3] = lines[3], lines[2]
    else:
        lines = lines[:-1]
    _write(log, lines)
    ok, problems, _ = _ok(log)
    assert not ok and problems


def test_rewritten_record_with_recomputed_hash_fails_the_signature(log):
    lines = _lines(log)
    rec = json.loads(lines[5])
    rec["reason"] = "nothing to see here"
    rec["hash"] = record_hash(rec)  # the publicly known algorithm
    lines[5] = json.dumps(rec)
    _write(log, lines)
    ok, problems, _ = _ok(log)
    assert not ok and any("signature invalid" in p or "chain broken" in p for p in problems)


def test_forgery_resigned_with_stolen_key_is_caught_by_replay(log):
    """An attacker with the signing key rewrites a BLOCK into ALLOW and re-signs the whole tail."""
    lines = [json.loads(x) for x in _lines(log)]
    target = next(i for i, r in enumerate(lines) if r["decision"] == "BLOCK")
    lines[target]["decision"] = "ALLOW"
    prev = lines[target - 1]["hash"] if target else "0" * 64
    for r in lines[target:]:
        r["prev_hash"] = prev
        r["hash"] = record_hash(r)
        r["sig"] = base64.b64encode(log.key.sign(r["hash"].encode())).decode()
        prev = r["hash"]
    _write(log, [json.dumps(r) for r in lines])
    head = {"seq": lines[-1]["seq"], "hash": prev, "kid": log.kid, "at": lines[-1]["ts"]}
    from dwarpal.audit import canon

    head["sig"] = base64.b64encode(log.key.sign(canon(head))).decode()
    log.head_path.write_text(json.dumps(head))
    ok_plain, _, _ = _ok(log, replay=False)
    assert ok_plain  # the chain and signatures are now "valid"
    ok, problems, stats = _ok(log, replay=True)
    assert not ok and stats["mismatches"] == 1
    assert any("decision mismatch" in p for p in problems)


def test_pinned_key_rejects_a_swapped_public_key(log, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from dwarpal.audit import kid_of, pub_raw

    good = pub_raw(log.key).hex()
    other = Ed25519PrivateKey.generate()
    log.pub_path.write_text(f"{kid_of(pub_raw(other))} {pub_raw(other).hex()}\n")
    assert not verify(str(log.path), read_pubkeys(str(log.path)))[0]
    assert verify(str(log.path), read_pubkeys(str(log.path), pub_hex=[good]))[0]


def test_missing_head_is_reported(log):
    log.head_path.unlink()
    ok, problems, _ = _ok(log)
    assert not ok and any("head" in p for p in problems)


def test_restart_continues_the_chain(log, tmp_path):
    again = AuditLog(str(log.path), str(tmp_path / "key.pem"), fsync=False)
    again.append(_decision(9))
    ok, problems, stats = _ok(again)
    assert ok, problems
    assert stats["records"] == 9


def test_key_rotation_keeps_old_records_verifiable(log, tmp_path):
    rotated = AuditLog(str(log.path), str(tmp_path / "new-key.pem"), fsync=False)
    rotated.append(_decision(10))
    assert len(rotated.pub_path.read_text().splitlines()) == 2
    assert _ok(rotated)[0]


def test_siem_exports(log):
    rec = json.loads(_lines(log)[1])
    o = to_ocsf(rec)
    assert o["class_uid"] == 6003 and o["disposition"] == "Blocked" and o["actor"]["user"]["name"] == "finance"
    e = to_ecs(rec)
    assert e["event"]["action"] == "send_email" and e["user"]["name"] == "finance"


def test_copy_with_sidecars_verifies(log, tmp_path):
    dest = tmp_path / "copy"
    dest.mkdir()
    for p in log.path.parent.glob("audit.jsonl*"):
        shutil.copy(p, dest / p.name)
    assert verify(str(dest / "audit.jsonl"))[0]
