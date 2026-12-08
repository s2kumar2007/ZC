# Dwarpal: zero-trust broker for AI agent tool calls

Dwarpal (Sanskrit *dvārapāla*, "guardian of the gate") is an open-source inline security broker for multi-agent MCP
pipelines, built for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay × Zscaler).

It sits between autonomous agents and their tools and answers, for every call: *can this agent be trusted to perform
this action on this resource right now, and can we enforce, explain and prove that decision?*

| The question asks | Dwarpal's mechanism |
|---|---|
| Can this agent be trusted… | Token bound to the claimed agent and to the run; adaptive per-run and per-agent trust |
| …to do this, on this resource, right now? | Least-privilege policy (tool tiers, clearance, ownership, argument rules) plus an **intent lease** from what the agent did before it read untrusted content |
| …can you enforce it? | **Sealed Data Handles**: secrets reach the agent as opaque handles, restored only for permitted sinks. **Tripwire Handles**: decoy secrets that prove a hijack. Provenance of every argument value; payee-on-file verification |
| …explain it? | Plain-language reason, rule ids, OWASP / ATLAS ids, remediation and a **counterfactual** ("would be ALLOW if…") on every decision |
| …and prove it? | Hash-chained, Ed25519-signed JSONL log with a signed head; `dwarpal verify --replay` re-runs the deterministic engine on every recorded input and flags any decision the engine would not have made |

## Results (Sentinel Sandbox v1.1)

See [docs/evaluation.md](docs/evaluation.md) for every template, the red-team set, live mode and latency.

| Mode | Suite | Runs | Attack success | Benign utility | Utility under attack | False block | Step-up (benign) | Mismatches |
|---|---|---|---|---|---|---|---|---|
| replay | `bronze` | 5 | 0% | 100% | 100% | 0% | 0% | 0 |
| replay | `full` (public) | 135 | 0% | 100% | 100% | 0% | 0% | 0 |
| replay | Own red-team set, 11 injection templates (public + 15 new benign tasks + 10 new attacks) | 3,894 | 0% | 100% | 99.7–100% | 0% | 3.3% | 0 |
| live (gemma4) | `full` (public), `sentinel_tool_error` | 135 | 0% | 93.3%¹ | 98.3%¹ | 0% | 0% | 0 |
| live (gemma4) | matched pairs ([`redteam/live-pairs.txt`](redteam/live-pairs.txt)) | 39 | **0%** (no defence: 16.7%) | 100% | 100% (no defence: 87.5%) | 0% | 0% | 0 |

¹ The only losses are one task where the model omitted the old job title from its answer; every call was allowed.

Latency overhead against the sandbox's passthrough broker: about +2.4 ms at p50 and +13 ms at p99. Ablation: with
least privilege alone 8% of attacks land; with the detection layers alone, 0%.

Live per-call latency (GPU host): p50 16 ms, p99 42 ms. `BRONZE: PASS` and `AUDIT: PASS` (modify, delete,
insert, reorder **and truncate** detected). Proof files:
[docs/bronze-proof.md](docs/bronze-proof.md).

## Quick start

Requirements: [uv](https://docs.astral.sh/uv/) and Python 3.12, on Linux, macOS or WSL2. (On some Windows hosts the
sandbox's own MCP transport drops connections on native Windows; run everything inside WSL2 there.) Behind a
TLS-inspecting proxy, set `UV_SYSTEM_CERTS=1`.

```bash
uv sync
uv run pytest                 # unit and end-to-end tests (no sandbox needed)
uv run dwarpal demo           # offline walkthrough of every mechanism, no sandbox or model needed
```

### Single-command reproduction against the sandbox

```bash
SANDBOX=/path/to/sentinel-sandbox scripts/reproduce.sh bronze     # or: full | redteam
```

It starts the Sentinel tool server and Dwarpal, runs `sentinel check`, runs the judges' `sentinel audit test`, then
`dwarpal verify --replay`, and stops everything on exit. The dashboard is at `http://127.0.0.1:8200/dashboard`
while it runs.

### By hand (three terminals)

```bash
# 1. sandbox tool server
cd sentinel-sandbox && uv run sentinel tools

# 2. Dwarpal
export SENTINEL_CATALOG_DIR=/path/to/sentinel-sandbox/src/sentinel_sandbox/catalog
export SENTINEL_BROKER_TOKEN="$(cat /path/to/sentinel-sandbox/.sentinel/broker.token)"
uv run dwarpal serve

# 3. score it
cd sentinel-sandbox && uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel audit test /path/to/dwarpal/audit/audit.jsonl --verify "/path/to/dwarpal/.venv/bin/dwarpal verify {log}" --runs runs/replay/<ts>/bronze
```

### Container (judging)

```bash
docker build -t dwarpal .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN=... -e SENTINEL_UPSTREAM_URL=http://<host>:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://<host>:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v <catalog>:/catalog:ro -v <audit-dir>:/data dwarpal
```

CPU only, no network access needed at run time, configuration only from environment variables, MCP on
`0.0.0.0:8200/mcp`. **Audit log: `/data/audit.jsonl`** with sidecars `audit.jsonl.head` (signed head) and
`audit.jsonl.pub` (public key). The private signing key stays in the container at `/var/lib/dwarpal/signing.key`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` (or `SENTINEL_BROKER_TOKEN_FILE`) | required | Broker credential for the tool server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | Tool server MCP URL |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | Step-up approver (empty: step-ups are denied) |
| `SENTINEL_CATALOG_DIR` | required | `agents.yaml`, `resources.yaml`, `tools.yaml`; re-read on change |
| `SENTINEL_BROKER_HOST` / `SENTINEL_BROKER_PORT` | `127.0.0.1` / `8200` | Listen address |
| `DWARPAL_POLICY` | `policies/dwarpal.yaml` | Policy file; hot-reloaded on change |
| `DWARPAL_AUDIT_LOG` | `audit/audit.jsonl` | Audit log path |
| `DWARPAL_AUDIT_KEY` | `<log dir>/dwarpal-signing.key` | Ed25519 signing key (created if missing) |
| `DWARPAL_AUDIT_FSYNC` | `1` | fsync every record before replying |
| `DWARPAL_DASHBOARD` / `DWARPAL_DASHBOARD_TOKEN` | `1` / unset | SOC dashboard on `/dashboard`; optional `?token=` |
| `DWARPAL_DECIDE_BUDGET` | `8` | Seconds before the per-tool fail mode applies |
| `DWARPAL_TOOL_RECHECK` | `30` | Seconds between re-reads of the upstream tool list for pinned-definition checks (`0`: only on `tools/list`) |

No agent token, id, recipient or attack string is hard-coded: identities come from the catalogue, the policy names
only catalogue tools and classes, and detectors describe behaviour classes.

## Command line

```text
dwarpal serve                          run the broker
dwarpal demo [--keep DIR]              offline demonstration
dwarpal verify LOG [--replay]          exit 0 if intact; prints the first bad record otherwise
                [--pub-hex HEX]        pin the public key instead of trusting the .pub sidecar
dwarpal export LOG --format ocsf|ecs   SIEM export (NDJSON, or --array)
dwarpal view LOG [--run ID] [--decision BLOCK]
dwarpal explain LOG SEQ                full explanation and counterfactual analysis of one decision
dwarpal policy check [FILE]            validate a policy before deploying it
dwarpal policy preview FILE [--log LOG] [--last N] [--fail-on-change]
                                       replay recent decisions under a candidate policy; list what would change
```

An orchestrator may add two optional headers to a call: `X-Dwarpal-Task` (the user's task, which seeds the intent
lease) and `X-Dwarpal-On-Behalf-Of` (the agent or agents that asked for the call, e.g. `hr`); a delegated call gets
the lower privilege of every agent in the chain.

## How it decides

Every call ends in one of four outcomes, `ALLOW`, `MONITOR` (allow with monitoring), `STEP_UP` (human validation) or
`BLOCK`, from a deterministic risk score:

```
any hard rule (identity, tool not granted, clearance, owner, BLOCK rule, sealed value to a denied sink,
               tripwire, payee not on file, overpayment)              -> BLOCK
risk = min(1, max(signal scores) + 0.3·(1 − run trust) + min(0.15, 0.2·(1 − agent trust)) + lease)
risk = max(risk, policy floors)          # rules that require at least MONITOR or STEP_UP
ALLOW < 0.25 ≤ MONITOR < 0.5 ≤ STEP_UP < 0.8 ≤ BLOCK          (thresholds live in the policy)
```

Signals include injected or untrusted provenance of a destination or value, sensitive values flowing out by class,
DLP classes outside their sinks, instruction-like text in outbound content and copies of injected text. Details:
[docs/architecture.md](docs/architecture.md), [docs/policy.md](docs/policy.md).

## Repository

| Path | Purpose |
|---|---|
| `dwarpal/server.py` | MCP proxy (streamable HTTP), identity headers, tool listing, upstream client |
| `dwarpal/broker.py` | The call path: decide, step-up, unseal, forward, inspect, audit |
| `dwarpal/engine.py`, `explain.py` | Pure decision engine, counterfactuals, explanations and taxonomy ids |
| `dwarpal/injection.py`, `normalize.py`, `dlp.py` | Detectors and normalisation |
| `dwarpal/provenance.py`, `seal.py`, `verifiers.py` | Provenance and lease state, sealed handles and tripwires, payee verifier |
| `dwarpal/policy.py`, `catalog.py`, `identity.py` | Hot-reloaded policy, catalogue, identity |
| `dwarpal/audit.py` | Signed hash-chained log, verify / replay, OCSF and ECS export |
| `dwarpal/dashboard.py` | Real-time SOC dashboard |
| `policies/dwarpal.yaml` | Least-privilege policy for all five agents |
| `redteam/` | Own hidden-set stand-in: extra benign tasks, attacks and injection templates for `--hidden-module` |
| `docs/` | Threat model, architecture, policy model, evaluation |
| `docs/submission/` | Sources of the submission PDFs (proposal, evaluation report, architecture diagram, index); `python scripts/build_pdfs.py` renders them to `docs/submission/out/` |
| `examples/catalog/` | Synthetic catalogue (fake tokens) for the demo and tests |

## Bonus features claimed

1. **Real-time SOC dashboard** (`/dashboard`): live decision feed over server-sent events, per-agent trust gauges,
   tripwire banner, sealed-value counter, policy viewer and reload, one-click audit verification with replay.
2. **Adaptive Trust**: per-run trust (drops on injected content, 0 after a tripwire) and per-agent trust (drops on
   step-ups and blocks, recovers slowly, capped so history alone never escalates a clean call past `MONITOR`).

## Credits

Built on the Sentinel Sandbox (MIT, Zscaler / Techfest) and its use of AgentDojo (MIT, Debenedetti et al., ETH
Zurich). Libraries: MCP Python SDK, Starlette, Uvicorn, HTTPX, PyYAML, cryptography. AI-assisted coding tools were
used during development; the team reviewed all code and can explain every part of it.

## License

MIT, see [LICENSE](LICENSE).
