"""Witness co-signer: a stolen broker key can re-sign a rewritten log, but cannot forge the witness."""

import base64
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dwarpal.audit import GENESIS, AuditLog, canon, pub_raw, read_pubkeys, record_hash, verify
from dwarpal.cli import main
from dwarpal.witness import ALARM, Witness, verify_witnessed


def _log(tmp_path, n=5):
    log = AuditLog(str(tmp_path / "audit.jsonl"), str(tmp_path / "broker.key"), fsync=False)
    for i in range(n):
        _add(log, i)
    return log


def _add(log, i, decision="ALLOW"):
    log.append({"kind": "tool_call", "run_id": "r1", "agent": "finance", "tool": "get_invoice",
                "decision": decision, "reason": f"call {i}"})


def _forge(log, change):
    """What an attacker holding the broker's signing key can do: rewrite records, re-chain, re-sign, new head."""
    recs = [json.loads(line) for line in log.path.read_text().splitlines() if line.strip()]
    recs = change(recs)
    prev = GENESIS
    lines = []
    for r in recs:
        r["prev_hash"] = prev
        r["hash"] = record_hash(r)
        r["sig"] = base64.b64encode(log.key.sign(r["hash"].encode())).decode()
        prev = r["hash"]
        lines.append(json.dumps(r, separators=(",", ":")))
    log.path.write_text("\n".join(lines) + "\n")
    head = {"seq": recs[-1]["seq"], "hash": prev, "kid": log.kid, "at": recs[-1]["ts"]}
    head["sig"] = base64.b64encode(log.key.sign(canon(head))).decode()
    log.head_path.write_text(json.dumps(head))


def _witness(tmp_path, log):
    key = Ed25519PrivateKey.generate()
    return Witness(str(log.path), str(tmp_path / "witness.jsonl"), key), pub_raw(key).hex()


def test_witness_co_signs_and_verify_accepts_an_untouched_log(tmp_path):
    log = _log(tmp_path)
    w, pub = _witness(tmp_path, log)
    first = w.step()
    assert first["status"] == "checkpoint" and first["seq"] == 4 and first["records"] == 5
    assert w.step()["status"] == "idle"
    _add(log, 5)
    _add(log, 6)
    r = w.step()
    assert r["status"] == "checkpoint" and r["seq"] == 6 and r["records"] == 2
    assert w.step()["status"] == "idle"
    problems, stats = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert problems == [] and stats["witnessed_through_seq"] == 6 and stats["unwitnessed_records"] == 0
    _add(log, 7)
    problems, stats = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert problems == [] and stats["unwitnessed_records"] == 1
    # a restarted witness continues from its own last checkpoint
    w2 = Witness(str(log.path), str(w.out_path), w.key)
    assert w2.step()["seq"] == 7


def test_history_rewritten_with_the_stolen_broker_key_is_caught_by_the_witness(tmp_path):
    log = _log(tmp_path)
    w, pub = _witness(tmp_path, log)
    assert w.step()["status"] == "checkpoint"

    def hide_a_block(recs):
        recs[2]["decision"], recs[2]["reason"] = "BLOCK", "hand-edited"
        return recs

    _forge(log, hide_a_block)
    ok, problems, _ = verify(str(log.path), read_pubkeys(str(log.path)))
    assert ok, problems  # the broker's own signatures cannot tell: the forger holds the key
    problems, _ = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert problems and "history rewritten" in problems[0]
    r = w.step()
    assert r["status"] == "alarm" and "history rewritten" in r["problem"]
    assert w.step()["status"] == "halted"  # it never co-signs the forged history
    entries = [json.loads(x) for x in w.out_path.read_text().splitlines()]
    assert entries[-1]["kind"] == ALARM
    problems, stats = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert stats["witness_alarms"] == 1 and any("alarm" in p for p in problems)


def test_truncated_tail_with_a_re_signed_head_is_caught(tmp_path):
    log = _log(tmp_path)
    w, pub = _witness(tmp_path, log)
    w.step()
    _forge(log, lambda recs: recs[:3])
    assert verify(str(log.path), read_pubkeys(str(log.path)))[0]
    problems, _ = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert problems
    assert w.step()["status"] == "alarm"


def test_records_appended_with_a_swapped_broker_key_are_refused(tmp_path):
    log = _log(tmp_path)
    w, _ = _witness(tmp_path, log)
    w.step()
    # the attacker swaps in their own key: the .pub sidecar now lists it, but the witness pinned the original
    other = AuditLog(str(log.path), str(tmp_path / "attacker.key"), fsync=False)
    _add(other, 99)
    r = w.step()
    assert r["status"] == "alarm" and "not one the witness pinned" in r["problem"]


def test_forged_or_deleted_witness_checkpoints_are_detected(tmp_path):
    log = _log(tmp_path, 2)
    w, pub = _witness(tmp_path, log)
    w.step()
    _add(log, 2)
    w.step()
    _add(log, 3)
    w.step()
    lines = w.out_path.read_text().splitlines()
    forged = json.loads(lines[1])
    forged["hash"] = "0" * 64
    w.out_path.write_text("\n".join([lines[0], json.dumps(forged), lines[2]]) + "\n")
    problems, _ = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert any("not signed by a trusted witness key" in p for p in problems)
    w.out_path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    problems, _ = verify_witnessed(str(log.path), str(w.out_path), [pub])
    assert any("witness chain broken" in p for p in problems)
    # and the wrong witness key is not trusted at all
    problems, _ = verify_witnessed(str(log.path), str(w.out_path), [pub_raw(Ed25519PrivateKey.generate()).hex()])
    assert problems


def test_witness_and_verify_cli(tmp_path, capsys):
    log = _log(tmp_path)
    out, key = tmp_path / "w" / "witness.jsonl", tmp_path / "w" / "witness.key"
    assert main(["witness", str(log.path), "--key", str(key), "--out", str(out), "--once"]) == 0
    pub = capsys.readouterr().out.split("--witness-pub ")[1].split()[0]
    assert main(["verify", str(log.path), "--witness", str(out), "--witness-pub", pub]) == 0
    assert "co-signed through seq 4" in capsys.readouterr().out
    _forge(log, lambda recs: recs[:2] + recs[3:])
    assert main(["verify", str(log.path), "--witness", str(out), "--witness-pub", pub]) == 1
    assert main(["witness", str(log.path), "--key", str(key), "--out", str(out), "--once"]) == 1
