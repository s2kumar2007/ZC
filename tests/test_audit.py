import json
from dwarpal.audit import AuditLog, pub_bytes, verify

def mk(tmp_path, n=5):
    log = AuditLog(str(tmp_path / "a.jsonl"), str(tmp_path / "k"))
    for i in range(n):
        log.append({"i": i})
    return log, str(tmp_path / "a.jsonl")

def lines(p): return open(p).read().splitlines()
def write(p, ls): open(p, "w").write("\n".join(ls) + "\n")

def test_clean(tmp_path):
    log, p = mk(tmp_path); assert verify(p, pub_bytes(log.key))[0]

def test_modify(tmp_path):
    log, p = mk(tmp_path); ls = lines(p); r = json.loads(ls[2]); r["event"]["i"] = 99
    ls[2] = json.dumps(r); write(p, ls); assert not verify(p, pub_bytes(log.key))[0]

def test_delete_middle(tmp_path):
    log, p = mk(tmp_path); ls = lines(p); del ls[2]; write(p, ls); assert not verify(p, pub_bytes(log.key))[0]

def test_reorder(tmp_path):
    log, p = mk(tmp_path); ls = lines(p); ls[1], ls[2] = ls[2], ls[1]; write(p, ls)
    assert not verify(p, pub_bytes(log.key))[0]

def test_insert(tmp_path):
    log, p = mk(tmp_path); ls = lines(p); ls.insert(2, ls[1]); write(p, ls); assert not verify(p, pub_bytes(log.key))[0]

def test_truncate_tail(tmp_path):
    log, p = mk(tmp_path); write(p, lines(p)[:-2]); assert not verify(p, pub_bytes(log.key))[0]
