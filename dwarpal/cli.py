"""dwarpal command line.

  dwarpal init DIR --from mcp.json      connect to your MCP servers and write a starter catalogue and policy
  dwarpal serve [--home DIR]            run the broker (from an init directory, or environment variables)
  dwarpal demo [--keep DIR]             offline demonstration of every mechanism (no sandbox needed)
  dwarpal agent|approver ACTION NAME    add, rotate, revoke or list tokens (--home DIR)
  dwarpal suggest --home DIR            suggest a policy from what agents really did
  dwarpal verify LOG [--replay]         verify the audit log; exit 0 if intact, 1 otherwise
  dwarpal export LOG [--format ocsf]    SIEM export (OCSF API Activity or ECS), NDJSON or a JSON array
  dwarpal view LOG [--run ID]           human-readable view
  dwarpal explain LOG SEQ               the full explanation of one decision
  dwarpal policy check [FILE]           validate a policy file without loading it into a broker
  dwarpal policy preview FILE [--log]   replay recent decisions under a candidate policy; show what would change
  dwarpal approver-key FILE             create (or show) an approver key; prints the public key for the broker
  dwarpal approve-tool TOOL DIGEST      sign an approval of a changed tool definition (--key, --approver)
  dwarpal witness LOG --key K --out F   co-sign the audit log from a separate process (see dwarpal/witness.py)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys


def _verify(a) -> int:
    from .audit import read_pubkeys, verify

    keys = read_pubkeys(a.log, a.pub, a.pub_hex)
    ok, problems, stats = verify(a.log, keys, replay=a.replay, require_head=not a.no_head)
    if a.witness:
        from .witness import verify_witnessed

        wproblems, wstats = verify_witnessed(a.log, a.witness, a.witness_pub or [])
        problems, stats, ok = problems + wproblems, {**stats, **wstats}, ok and not wproblems
    if a.json:
        print(json.dumps({"ok": ok, "problems": problems, "stats": stats}, indent=2))
    else:
        print(f"{'AUDIT OK' if ok else 'AUDIT TAMPERED'}: {stats['records']} records, decisions {stats['decisions']}")
        if a.replay:
            print(f"replayed {stats['replayed']} decisions, {stats['mismatches']} mismatches")
        if a.witness:
            print(f"witness: {stats['witness_checkpoints']} checkpoints, co-signed through seq "
                  f"{stats['witnessed_through_seq']}, {stats['unwitnessed_records']} newer records not yet witnessed")
        if problems:
            print(f"first problem: {problems[0]}")
            for p in problems[1:20]:
                print(f"  also: {p}")
            if len(problems) > 20:
                print(f"  ... {len(problems) - 20} more")
    return 0 if ok else 1


def _export(a) -> int:
    from .audit import iter_records, to_ecs, to_ocsf

    conv = to_ocsf if a.format == "ocsf" else to_ecs
    rows = (conv(r) for r in iter_records(a.log) if a.all or r.get("kind", "tool_call") == "tool_call")
    out = open(a.out, "w", encoding="utf-8") if a.out else sys.stdout
    try:
        if a.array:
            json.dump(list(rows), out, indent=1, ensure_ascii=False)
            out.write("\n")
        else:
            for row in rows:
                out.write(json.dumps(row, ensure_ascii=False) + "\n")
    finally:
        if a.out:
            out.close()
    return 0


def _view(a) -> int:
    from .audit import iter_records, view_line

    records = [r for r in iter_records(a.log) if not a.run or str(r.get("run_id", "")).startswith(a.run)]
    if a.decision:
        records = [r for r in records if r.get("decision") == a.decision]
    if a.tail:
        records = records[-a.tail :]
    print(f"{'seq':>5} {'time':12} {'run':8} {'agent':9} {'tool':22} {'decision':8} reason")
    for r in records:
        print(view_line(r, a.width))
    return 0


def _explain(a) -> int:
    from .audit import iter_records
    from .engine import counterfactuals, evaluate

    for r in iter_records(a.log):
        if r.get("seq") == a.seq:
            print(f"seq {r['seq']}  {r.get('ts')}  run {r.get('run_id')}")
            print(f"{r.get('agent')} -> {r.get('tool')}  resource {r.get('resource')} ({r.get('classification')})")
            print(f"decision {r.get('decision')}  risk {r.get('risk_score')}  trust {r.get('trust_score')}")
            print(f"\n{r.get('reason')}\n")
            print(f"remediation: {r.get('remediation')}")
            print(f"policy ids:  {', '.join(r.get('policy_ids') or [])}")
            print(f"taxonomy:    {'; '.join(r.get('taxonomy') or [])}")
            print(f"signals:     {json.dumps(r.get('signals'))}")
            if isinstance(r.get("engine"), dict):
                outcome, risk = evaluate(r["engine"])
                print(f"replay:      engine computes {outcome} (risk {risk:.2f})")
                print(f"counterfactual analysis: {json.dumps(counterfactuals(r['engine']))}")
            return 0
    print(f"no record with seq {a.seq}", file=sys.stderr)
    return 1


def _policy_check(a) -> int:
    import yaml

    from .config import Settings
    from .policy import PolicyError, validate

    path = a.file or Settings().policy_path
    try:
        with open(path, "rb") as f:
            pol = validate(yaml.safe_load(f) or {})
    except (OSError, yaml.YAMLError, PolicyError) as e:
        print(f"POLICY INVALID: {path}: {e}")
        return 1
    print(f"POLICY OK: {path}: {len(pol['agents'])} agents, {len(pol['rules'])} rules, thresholds {pol['thresholds']}")
    return 0


def _policy_preview(a) -> int:
    from .catalog import Catalog
    from .config import Settings
    from .policy import PolicyError
    from .preview import preview, render, to_json

    s = Settings()
    try:
        report = preview(
            a.log or s.audit_log, a.file, a.current or s.policy_path, Catalog(a.catalog or s.catalog_dir or None),
            last=a.last,
        )
    except (OSError, PolicyError, RuntimeError) as e:
        print(f"PREVIEW FAILED: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(to_json(report))
    else:
        for line in render(report, a.show):
            print(line)
    return 1 if a.fail_on_change and report["changed"] else 0


def _approver_key(a) -> int:
    from .audit import kid_of, load_or_create_key, pub_raw

    raw = pub_raw(load_or_create_key(a.file))
    print(f"approver key {a.file} (kid {kid_of(raw)})")
    print(f"give the broker its public key: DWARPAL_APPROVER_PUBKEYS={raw.hex()}")
    return 0


def _approve_tool(a) -> int:

    from . import toolapproval
    from .audit import load_or_create_key

    path = a.approvals or os.environ.get("DWARPAL_TOOL_APPROVALS")
    if not path:
        print("APPROVE FAILED: give --approvals or set DWARPAL_TOOL_APPROVALS", file=sys.stderr)
        return 2
    if not os.path.exists(a.key):
        print(f"APPROVE FAILED: no approver key at {a.key} (create one with: dwarpal approver-key {a.key})",
              file=sys.stderr)
        return 2
    approval = toolapproval.sign_approval(load_or_create_key(a.key), a.tool, a.digest, a.approver)
    toolapproval.append(path, approval)
    print(f"approved {a.tool} definition {a.digest} as {a.approver} (key {approval['kid']}); "
          f"the broker picks it up at its next tool check")
    return 0


def _witness(a) -> int:
    from .audit import load_or_create_key
    from .witness import Witness

    try:
        w = Witness(a.log, a.out, load_or_create_key(a.key), a.pub_hex)
    except RuntimeError as e:
        print(f"WITNESS FAILED: {e}", file=sys.stderr)
        return 2
    print(f"witness key {w.wkid}; verify with: dwarpal verify {a.log} --witness {a.out} --witness-pub {w.public_hex}",
          flush=True)
    try:
        return w.run(a.interval, once=a.once, echo=lambda m: print(m, flush=True))
    except KeyboardInterrupt:
        return 0


def _access(a) -> int:
    from pathlib import Path

    from . import access
    from .store import StateStore

    path = Path(a.home) / ("catalog/agents.yaml" if a.cmd == "agent" else "approvers.yaml")
    try:
        if a.action == "list":
            for name, entry in access.load(path).items():
                entry = entry if isinstance(entry, dict) else {}
                state = "EXPIRED" if access.expired(entry) else f"expires {entry.get('expires') or 'never'}"
                print(f"{name:24} {state}")
            return 0
        if not a.name:
            raise access.AccessError(f"give the {a.cmd}'s name")
        if a.action == "revoke":
            access.revoke(path, a.name)
            if (Path(a.home) / "state.db").exists():
                store = StateStore(Path(a.home) / "state.db", Path(a.home) / "state.key")
                ended = store.end_grants(a.cmd, a.name)
                store.close()
                if ended:
                    print(f"disconnected {ended} app(s) that depended on {a.name}")
            print(f"revoked {a.name}; a running broker refuses it from now on")
            return 0
        token = access.add(path, a.name, a.days, replace=a.action == "rotate")
    except access.AccessError as e:
        print(f"{a.cmd.upper()} FAILED: {e}", file=sys.stderr)
        return 2
    print(f"token for {a.name} (shown once, not stored):\n  {token}")
    if a.cmd == "agent" and a.action == "add":
        print("Until policy.yaml has an entry for it, it may read Internal data; everything else needs approval.")
    return 0


def _suggest(a) -> int:
    from pathlib import Path

    import yaml

    from . import suggest
    from .catalog import Catalog
    from .policy import PolicyError, validate

    home = Path(a.home)
    log, policy = home / "audit" / "audit.jsonl", home / "policy.yaml"
    try:
        raw = yaml.safe_load(policy.read_text(encoding="utf-8"))
        tools = Catalog(home / "catalog").tools()
        report = suggest.analyse(str(log), validate(raw), tools, a.min_calls)
        print("\n".join(suggest.render(report)))
        if a.write:
            with open(a.write, "x", encoding="utf-8") as f:
                f.write("# Suggested by `dwarpal suggest`. Review it before replacing policy.yaml.\n")
                yaml.safe_dump(suggest.apply(raw, report, tools), f, sort_keys=False, allow_unicode=True, width=110)
            print(f"\nWrote {a.write}. See what it would change:\n  dwarpal policy preview {a.write} --log {log} "
                  f"--current {policy} --catalog {home / 'catalog'}")
    except (OSError, yaml.YAMLError, PolicyError) as e:
        print(f"SUGGEST FAILED: {e}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser("dwarpal", description="Dwarpal zero-trust broker for AI agent tool calls")
    sub = p.add_subparsers(dest="cmd", required=True)

    ini = sub.add_parser("init", help="write a starter configuration for your own MCP servers")
    ini.add_argument("dir", help="directory to create")
    ini.add_argument("--from", dest="source", required=True, help="an mcpServers file (JSON or YAML)")
    ini.add_argument("--agent", default="assistant", help="id of the first agent (default: assistant)")
    ini.add_argument("--domain", action="append", default=[], help="your organisation's domain (repeatable)")
    ini.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for each server")
    ini.add_argument("--approver", default="admin", help="name of the first person who can approve (default: admin)")
    ini.add_argument("--watch", action="store_true", help="start in watch mode: record, but block nothing")
    ini.add_argument("--days", type=int, default=90, help="days until the tokens expire (0: never)")
    for kind, what in (("agent", "agents that may call tools"), ("approver", "people who may approve calls")):
        ac = sub.add_parser(kind, help=f"add, rotate, revoke or list the {what}")
        ac.add_argument("action", choices=["add", "rotate", "revoke", "list"])
        ac.add_argument("name", nargs="?")
        ac.add_argument("--home", required=True, help="directory made by `dwarpal init`")
        ac.add_argument("--days", type=int, default=90, help="days until the token expires (0: never)")
    sg = sub.add_parser("suggest", help="suggest a policy from what agents really did")
    sg.add_argument("--home", required=True, help="directory made by `dwarpal init`")
    sg.add_argument("--min-calls", type=int, default=3, help="clean calls needed before suggesting allow")
    sg.add_argument("--write", metavar="FILE", help="write the suggested policy to a new file")
    sv = sub.add_parser("serve", help="run the broker")
    sv.add_argument("--home", help="directory made by `dwarpal init`")
    dm = sub.add_parser("demo", help="offline demonstration (no sandbox needed)")
    dm.add_argument("--keep", help="keep the demo's catalogue, policy and audit log in this directory")

    v = sub.add_parser("verify", help="verify an audit log")
    v.add_argument("log")
    v.add_argument("--replay", action="store_true", help="also re-run the engine on every recorded decision")
    v.add_argument("--pub", help="public key file (default: <log>.pub)")
    v.add_argument("--pub-hex", action="append", help="pin a public key (hex); ignores the .pub sidecar")
    v.add_argument("--no-head", action="store_true", help="do not require the signed head file")
    v.add_argument("--json", action="store_true")
    v.add_argument("--witness", help="witness checkpoint file: also check the log against it")
    v.add_argument("--witness-pub", action="append", help="trusted witness public key (hex)")

    wt = sub.add_parser("witness", help="co-sign the audit log from a separate process")
    wt.add_argument("log")
    wt.add_argument("--key", required=True, help="witness private key file (created if missing)")
    wt.add_argument("--out", required=True, help="checkpoint file, kept where the broker cannot write")
    wt.add_argument("--pub-hex", action="append", help="pin the broker's public key (default: <log>.pub, first run)")
    wt.add_argument("--interval", type=float, default=5.0, help="seconds between passes")
    wt.add_argument("--once", action="store_true", help="one pass, then exit")

    e = sub.add_parser("export", help="export the audit log for a SIEM")
    e.add_argument("log")
    e.add_argument("--format", choices=["ocsf", "ecs"], default="ocsf")
    e.add_argument("--array", action="store_true", help="one JSON array instead of NDJSON")
    e.add_argument("--all", action="store_true", help="include policy and startup records")
    e.add_argument("--out")

    w = sub.add_parser("view", help="human-readable audit view")
    w.add_argument("log")
    w.add_argument("--run")
    w.add_argument("--decision", choices=["ALLOW", "MONITOR", "STEP_UP", "BLOCK"])
    w.add_argument("--tail", type=int)
    w.add_argument("--width", type=int, default=160)

    x = sub.add_parser("explain", help="explain one decision")
    x.add_argument("log")
    x.add_argument("seq", type=int)

    pc = sub.add_parser("policy", help="policy tools")
    pcs = pc.add_subparsers(dest="pcmd", required=True)
    chk = pcs.add_parser("check")
    chk.add_argument("file", nargs="?")
    pv = pcs.add_parser("preview", help="replay recent decisions under a candidate policy before it goes live")
    pv.add_argument("file", help="the candidate policy file")
    pv.add_argument("--log", help="audit log (default: $DWARPAL_AUDIT_LOG)")
    pv.add_argument("--current", help="policy in force (default: $DWARPAL_POLICY)")
    pv.add_argument("--catalog", help="catalogue directory (default: $SENTINEL_CATALOG_DIR)")
    pv.add_argument("--last", type=int, default=500, help="replay the last N decisions (0: all)")
    pv.add_argument("--show", type=int, default=40)
    pv.add_argument("--json", action="store_true")
    pv.add_argument("--fail-on-change", action="store_true", help="exit 1 if any decision would change (for CI)")

    ak = sub.add_parser("approver-key", help="create or show an approver key for tool re-approval")
    ak.add_argument("file")
    at = sub.add_parser("approve-tool", help="sign an approval of a changed tool definition")
    at.add_argument("tool")
    at.add_argument("digest", help="the definition digest from the broker's block event")
    at.add_argument("--key", required=True, help="approver private key file")
    at.add_argument("--approver", required=True, help="who is approving (recorded in the audit log)")
    at.add_argument("--approvals", help="approvals file (default: $DWARPAL_TOOL_APPROVALS)")

    a = p.parse_args(argv)
    if a.cmd == "serve":
        from .config import Settings
        from .server import serve
        from .upstreams import ServersError

        home = a.home or os.environ.get("DWARPAL_HOME")
        try:
            asyncio.run(serve(Settings.from_home(home) if home else None))
        except (RuntimeError, ServersError) as e:
            print(f"SERVE FAILED: {e}", file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            pass
        return 0
    if a.cmd == "init":
        from .onboard import init

        return init(a.dir, a.source, a.agent, a.domain, a.timeout, a.approver, a.watch, a.days)
    if a.cmd in ("agent", "approver"):
        return _access(a)
    if a.cmd == "suggest":
        return _suggest(a)
    if a.cmd == "demo":
        from .demo import run

        return run(a.keep)
    if a.cmd == "verify":
        return _verify(a)
    if a.cmd == "export":
        return _export(a)
    if a.cmd == "view":
        return _view(a)
    if a.cmd == "explain":
        return _explain(a)
    if a.cmd == "witness":
        return _witness(a)
    if a.cmd == "approver-key":
        return _approver_key(a)
    if a.cmd == "approve-tool":
        return _approve_tool(a)
    if a.cmd == "policy":
        return _policy_preview(a) if a.pcmd == "preview" else _policy_check(a)
    return 2


if __name__ == "__main__":
    sys.exit(main())
