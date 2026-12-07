import argparse, json, sys
from .audit import load_or_create_key, pub_bytes, verify

def main(argv=None):
    p = argparse.ArgumentParser("dwarpal")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify audit log integrity")
    v.add_argument("--log", default="audit/audit.jsonl")
    v.add_argument("--key", default="audit/audit.key", help="private key (public part is derived) ")
    v.add_argument("--pub-hex", help="verify with a public key given as hex instead")
    d = sub.add_parser("demo", help="run the offline demo of all four outcomes")
    a = p.parse_args(argv)
    if a.cmd == "verify":
        pub = bytes.fromhex(a.pub_hex) if a.pub_hex else pub_bytes(load_or_create_key(a.key))
        ok, errs = verify(a.log, pub)
        print("AUDIT: OK" if ok else "AUDIT: TAMPERED")
        for e in errs:
            print(" -", e)
        return 0 if ok else 1
    if a.cmd == "demo":
        from scripts_demo import run
        return run()

if __name__ == "__main__":
    sys.exit(main())
