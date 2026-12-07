# Dwarpal (working name)

Inline zero-trust security broker for multi-agent MCP pipelines. Built for *ZeroTrust AI: Securing the Agentic Enterprise* (Techfest 2026-27).

> **Status: initial commit.** Core engine, DLP, injection signals, taint tracking, hot-reload policy and the signed audit chain are implemented and tested. **Not done yet:** wiring `dwarpal/adapter.py` to the Sentinel Sandbox broker kit and passing `BRONZE`.

## Idea
Detect attack *flows*, not attack words: every value is tracked by origin, and values that came only from untrusted content may not choose a recipient, URL or account. Inputs are normalised (Unicode, zero-width, base64/hex/URL, HTML comments) before detection.

## Quickstart
```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .[dev]
pytest -q
python scripts_demo.py          # shows ALLOW / MONITOR / STEP_UP / BLOCK + tamper detection
dwarpal verify --log audit/audit.jsonl --key audit/audit.key
```

## Layout
| Path | Purpose |
|---|---|
| `dwarpal/engine.py` | decision pipeline, adaptive trust, fail-open/closed |
| `dwarpal/normalize.py` `dlp.py` `injection.py` `taint.py` | detection |
| `dwarpal/policy.py` + `policies/acme.yaml` | hot-reloaded per-agent least-privilege policy |
| `dwarpal/audit.py` | hash-chained, Ed25519-signed JSONL + signed head |
| `dwarpal/adapter.py` | **TODO** Sentinel broker-kit glue |

## Next steps
1. Wire the adapter to the sandbox broker kit; load tool/agent names from the catalogue instead of the placeholder YAML.
2. `sentinel check --suite bronze` -> record `BRONZE: PASS`, tag the commit.
3. `sentinel audit test`; replay + live benchmarks; threat model table (OWASP LLM/Agentic, MITRE ATLAS).
4. Optional: bundled ONNX injection classifier, SOC dashboard.

## Rules reminder
Original work only; credit all libraries/AI assistance; no hard-coded sandbox ids or attack strings; no real data.

License: MIT
