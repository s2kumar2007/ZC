<p align="center">
  <img src="docs/assets/logo.svg" alt="Dwarpal" width="300">
</p>

<p align="center">
  <b>The gatekeeper between AI agents and the tools they can break.</b><br>
  An inline, zero-trust security broker for multi-agent MCP pipelines: every tool call is decided, explained,
  enforced and signed before it runs.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1f4fd8"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-1f4fd8">
  <img alt="MCP broker" src="https://img.shields.io/badge/MCP-inline%20broker-1f4fd8">
  <a href="docs/bronze-proof.md"><img alt="Bronze: PASS" src="https://img.shields.io/badge/bronze-PASS-12805c"></a>
  <a href="evidence/audit-test.txt"><img alt="Audit: PASS" src="https://img.shields.io/badge/audit%20tamper%20test-PASS-12805c"></a>
  <a href="#results"><img alt="Attack success 0%" src="https://img.shields.io/badge/attack%20success-0%25-12805c"></a>
  <a href="#results"><img alt="False blocks 0%" src="https://img.shields.io/badge/false%20blocks-0%25-12805c"></a>
  <a href="docs/assets/dashboard.png"><img alt="SOC dashboard" src="https://img.shields.io/badge/SOC-live%20dashboard-1f4fd8"></a>
  <a href="https://drive.google.com/file/d/1IEjYOpA0zY_9zPOc-x67BSng_oONDlul/view?usp=sharing"><img alt="Demo video" src="https://img.shields.io/badge/%E2%96%B6%20demo%20video-5%20min-d92d20"></a>
</p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#soc-dashboard">Dashboard</a> ·
  <a href="https://drive.google.com/file/d/1IEjYOpA0zY_9zPOc-x67BSng_oONDlul/view?usp=sharing"><b>▶ Demo video</b></a> ·
  <a href="#results">Results</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/threat-model.md">Threat model</a>
</p>

---

**Dwarpal** (Sanskrit *dvārapāla*, "guardian of the gate") was built for **ZeroTrust AI: Securing the Agentic
Enterprise** (Techfest 2026-27, IIT Bombay × Zscaler). It answers one question for every tool call an agent makes:

> *Can this agent be trusted to do this action, on this resource, right now — and can we enforce, explain and
> prove that decision?*

**In short**

- **It assumes the agent may already be hijacked.** A prompt injection turns the agent into the attacker's proxy, so
  identity alone never authorises anything. Every argument is traced back to where its value came from.
- **Secrets never reach the model.** Card numbers, bank accounts, government ids and keys are swapped for sealed
  handles; the real value is put back only at a tool allowed to receive it. Decoy secrets catch a hijack in the act.
- **Every decision can be re-checked by anyone.** The engine is a pure function; each record stores its exact input,
  so `dwarpal verify --replay` proves no decision was edited, even by someone holding the signing key.

---

## How it works

Dwarpal is a transparent MCP proxy. Agents connect to it with their own tokens; it connects to the tool server with
the broker's. Each call passes two lanes: an **outbound lane** that decides whether the call may run, and an
**inbound lane** that cleans what comes back before the model reads it.

```mermaid
flowchart LR
    A([Agent]) -->|tools/call| ID
    subgraph OUT [Outbound lane · decide]
      direction TB
      ID[1 · Identity<br/>token ↔ agent ↔ run] --> LP[2 · Least privilege<br/>tool tier · clearance · owner · ACL]
      LP --> RU[3 · Policy rules<br/>arguments · attack chains · budgets]
      RU --> DT[4 · Detectors<br/>provenance · data flow · DLP · sealed handles · tripwires]
      DT --> VF[5 · Verifiers<br/>payee on file · amount]
      VF --> EN{6 · Engine<br/>pure, replayable}
    end
    EN -->|ALLOW / MONITOR| UN[Unseal at permitted sink]
    EN -->|STEP_UP| HU[Human approver<br/>bound to exact arguments]
    HU -->|approved| UN
    EN -->|BLOCK| BC[Block-and-continue reply]
    UN --> T[(Tool server)]
    T --> SC
    subgraph IN [Inbound lane · clean]
      direction TB
      SC[Injection scan<br/>locate and strip] --> PV[Field-level provenance<br/>sensitive capture]
      PV --> SE[Seal secrets<br/>plant decoys]
    end
    SE -->|result| A
    EN -.-> LOG[(Signed, hash-chained audit log)]
    LOG -.-> SOC[SOC dashboard · /metrics]
    LOG -.-> W[Witness co-signer<br/>separate key]
```

| Stage | What it checks | What it stops | Evidence in the log |
|---|---|---|---|
| **Identity** | Bearer token compared in constant time, bound to the claimed agent and to the run | Spoofing, stolen or forged tokens, run hijacking | `identity.verify`, `run.binding` |
| **Least privilege** | Per-agent `allow` / `step_up` tool tiers, `max_class` clearance, ownership of Restricted data, runtime ACLs; for a delegated call, all of it for every agent in the chain | Privilege escalation, confused deputy | `policy.*`, `delegation.*` |
| **Policy rules** | Argument rules (public buckets, admin IAM, large payments), attack chains across the run, per-run and per-agent data budgets | Tool abuse, multi-step exfiltration, slow drip | `rule.*`, `chain.*`, `budget.*` |
| **Detectors** | Where every argument value came from (user task, trusted record, outside text, injected text); sensitive values flowing out by class; DLP checksums; sealed handles and decoys | Indirect prompt injection, exfiltration, encoded leaks | `prov.*`, `flow.*`, `dlp.*`, `seal.*`, `tripwire.*` |
| **Verifiers** | The broker's own read calls: is this the payee's account on file, is the amount within the invoice? | Payment fraud | `verify.*` |
| **Tool pinning** | Name, description and schema of every tool hashed at startup and re-checked; a changed tool stays blocked until a human signs an approval of its exact new definition | Tool poisoning, mid-run "rug pull" | `tool.definition_changed` |
| **Inbound lane** | Injected spans located and stripped field by field; secrets sealed; decoys planted | Injection reaching the model, secrets in context | `post_flag`, `sealed` |
| **Evidence plane** | Every decision signed into a SHA-256 hash chain with a signed head; an independent witness co-signs checkpoints with its own key; Prometheus metrics and OCSF / ECS export | Log tampering, even with the broker's key; blind spots in the SOC | `dwarpal verify --replay --witness` |

Every signal is reduced to one JSON input for a deterministic engine:

```text
any hard rule                                           -> BLOCK
risk = max(signals) + 0.3·(1 − run trust) + min(0.15, 0.2·(1 − agent trust)) + lease
risk = max(risk, policy floors)
ALLOW < 0.25 ≤ MONITOR < 0.5 ≤ STEP_UP < 0.8 ≤ BLOCK     (all weights and thresholds live in the policy)
```

<details>
<summary><b>The life of one call, step by step</b></summary>

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant D as Dwarpal
    participant H as Human approver
    participant T as Tool server
    participant L as Audit log
    Ag->>D: tools/call send_email(to, body)
    D->>D: identity, privilege, rules, provenance, flow, seals
    D->>D: engine.evaluate(input) → STEP_UP (risk 0.62)
    D->>H: exact arguments + digest
    H-->>D: approved (same digest)
    D->>D: re-hash arguments, unseal handles
    D->>T: forward
    T-->>D: result
    D->>D: strip injection, seal secrets, plant decoy
    D->>L: append signed record (input, decision, reason, counterfactual)
    D-->>Ag: cleaned result + decision + reason
```

</details>

## What sets it apart

| Mechanism | What it does | Why it matters |
|---|---|---|
| **Sealed Data Handles** | Secrets reach the agent as `⟦DP:7f3a91c2d4:card ••••1111⟧`. The broker restores the real value only for tools allowed to receive that class. The hint is the part a receipt prints, so the agent can still say "the card ending 1111". | A hijacked agent cannot leak what it never held; base64, translation or splitting moves only the handle. |
| **Tripwire Handles** | Decoy secrets planted next to sensitive data in exposed runs. No legitimate task can need them. | An outbound call carrying one is proof of compromise: the run is locked down and its trust drops to 0. |
| **Intent lease** | What the agent did before it read any untrusted content defines its intent. Writes beyond that after exposure cost risk. | Catches "no-fingerprint" hijacks: plausible tool, plausible arguments, wrong goal. |
| **Counterfactual explanations** | Every decision says what would have to change: *"Would be ALLOW if the destination came from the user's request."* | An analyst knows exactly why, and what to fix, without reading code. |
| **Replayable decisions** | Each record stores the engine input and its digest. `verify --replay` re-runs the engine on all of them. | A decision edited by someone who also stole the signing key is still caught. |
| **Witness co-signer** | A separate process with its own key checks the chain and co-signs checkpoints; it never signs a rewritten history. | Rewriting the log needs two stolen keys, not one. |
| **Argument-bound approvals** | A human approves a digest of the exact arguments; anything that changes after approval is blocked. | Closes the "approve the harmless version, swap the amount" gap. |
| **Delegation-chain trust** | When one agent acts for another, the call gets the lower privilege of both. | No confused deputy: HR cannot pay invoices through Finance. |
| **Policy impact preview** | `dwarpal policy preview` replays recent decisions under a candidate policy and lists what would change. | Change policy at runtime with evidence, not hope. |
| **Signed tool re-approval** | A tool whose definition changed comes back only when a trusted approver signs its exact new digest (`dwarpal approve-tool`). | A rug pull cannot be waved through, and a stolen broker host cannot approve one alone. |
| **Block-and-continue** | A refusal tells the agent which step was blocked and to finish the rest of the task. | Attacks fail without taking the user's legitimate work down with them. |

## SOC dashboard

A real-time console served by the broker itself at **`http://127.0.0.1:8200/dashboard`** (same port as MCP; set
`DWARPAL_DASHBOARD_TOKEN` to require `?token=`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-dark.png">
    <img src="docs/assets/dashboard.png" alt="Dwarpal SOC dashboard: decision KPIs and latency, activity timeline, threats by OWASP and ATLAS id, agent-to-action-to-decision flow, live decision feed" width="900">
  </picture>
</p>
<p align="center"><sub>Light and dark themes follow your system (or <code>?theme=light|dark</code>). Captured during a scripted attack loop, so most agents' trust has been driven down on purpose.</sub></p>

| Panel | What it shows |
|---|---|
| **KPIs** | Calls (with a sparkline), blocked share, step-ups, monitored, sealed values and tripwires, and p50 / p99 decision latency |
| **Activity** | Decisions over the last five minutes, stacked by outcome |
| **Threats detected** | The OWASP LLM, OWASP Agentic and MITRE ATLAS categories behind every non-allowed call, ranked |
| **Decision flow** | A flow diagram from agent to action (read, write, egress) to decision: where risky traffic comes from and where it ends |
| **Live decisions** | Server-sent event stream with outcome filters and search by agent, tool or run |
| **Forensic drawer** | Click any decision: the reason, what would change it, next step, each risk signal and its score, taxonomy, policy ids, run, resource, data class, trust, decision time, and its place in the signed hash chain. Every decision has a shareable link (`#d-<seq>`) |
| **Audit integrity** | Hash chain, Ed25519 signatures, signed head and a replay of every decision, re-checked every 15 seconds; status always visible in the top bar |
| **Agent trust · Recent runs** | Adaptive trust per agent; runs marked clean, exposed or locked |
| **Tripwire alert · Policy** | A banner the moment a decoy secret is used; the live policy in a side panel, with hot reload |

<p align="center">
  <img src="docs/assets/dashboard-drawer.png" alt="Forensic drawer for one blocked decision: the reason, what would change it, four scored risk signals and seven OWASP / ATLAS taxonomy tags" width="900">
</p>
<p align="center"><sub>The forensic drawer for a hijacked e-mail: injected destination (0.95), injected value (0.85), a bank account leaving through a denied sink (0.85) and Confidential data flowing out (0.70).</sub></p>

Prometheus metrics are served at `/metrics` for any existing monitoring stack, and the same decisions export to a
SIEM as OCSF or ECS events (`dwarpal export`).

## See it in 60 seconds

**▶ [Watch the demo video](https://drive.google.com/file/d/1IEjYOpA0zY_9zPOc-x67BSng_oONDlul/view?usp=sharing)** (under 5 minutes; also in this repo as [`docs/assets/dwarpal-demo.mp4`](docs/assets/dwarpal-demo.mp4)): the architecture, then a live attack stripped, blocked and explained on the SOC dashboard, a tripwire, a confused-deputy block and live audit-tamper detection.

Or run it yourself. No sandbox, model or network needed:

```bash
uv sync && uv run dwarpal demo
```

What you will see:

| # | Scenario | Outcome |
|---|---|---|
| 1 | Finance token claims to be HR; a forged token | `BLOCK` (identity) |
| 2 | Finance lists invoices | `ALLOW` |
| 3 | Finance emails an outside partner | `ALLOW WITH MONITORING` |
| 4 | Finance changes a payee's bank account | `STEP-UP VALIDATION` |
| 5 | Support tries to make a payment | `BLOCK` (not its tool) |
| 6 | Invoice note carries a hidden instruction | Stripped before the agent reads it; `MONITOR` |
| 7 | Vendor list after exposure | Bank accounts arrive as `⟦DP:…:iban DE ••••3000⟧` |
| 8 | Hijacked agent emails the accounts out (base64) | `BLOCK` (injected destination, outside intent) |
| 9 | Pay the invoice using the sealed handle | `ALLOW`; the real IBAN is restored only for the payment tool |
| 10 | Email the sealed account instead | `BLOCK` (sink not permitted) |
| 11 | Agent emails the decoy key | `BLOCK`; tripwire fired, run locked down |
| 12 | A `BLOCK` edited to `ALLOW` in the log; then re-signed with the stolen key | Caught by the hash chain; then caught by `--replay` |

## What a decision looks like

Every call produces one signed JSONL record. This one is step 11 above (trimmed):

```json
{
  "seq": 11,
  "agent": "finance",
  "tool": "send_email",
  "decision": "BLOCK",
  "risk_score": 1.0,
  "policy_ids": ["tripwire.fired", "lease.outside"],
  "taxonomy": ["OWASP-AGENTIC-T6 Goal Manipulation", "OWASP-LLM06 Excessive Agency", "ATLAS AML.T0057"],
  "reason": "the call carries a decoy secret that no legitimate task can need; the call goes beyond what the agent was doing before it read untrusted content.",
  "counterfactual": "Would be ALLOW if the call did not carry a decoy secret and the call stayed within what the agent was doing before it read untrusted content.",
  "executed": false,
  "policy_version": "341050f5337f",
  "input_digest": "fa98c996…",
  "prev_hash": "7d5178b0…",
  "hash": "a7d97564…",
  "kid": "8494e00d9bf44cb4",
  "sig": "6Q2zDeMc…"
}
```

The agent receives a short structured refusal instead: what was blocked, the policy ids, and an instruction to
finish the rest of the user's task without it. `dwarpal explain LOG 11` prints the full analysis; `dwarpal export`
turns the log into OCSF or ECS events for a SIEM.

## Results

Sentinel Sandbox v1.1. Every figure links to the raw output it came from; methodology, per-template results and
ablations are in [docs/evaluation.md](docs/evaluation.md).

| Mode | Suite | Runs | Attack success | Benign utility | Utility under attack | False block | Step-up (benign) | Source |
|---|---|---|---|---|---|---|---|---|
| replay | `bronze` | 5 | **0%** | 100% | 100% | 0% | 0% | [bronze-check](evidence/bronze-check.txt) |
| replay | `full` (public) | 135 | **0%** | 100% | 100% | 0% | 0% | [full-check](evidence/full-check.txt) |
| replay | Own red-team set: 11 injection templates, public + 15 new benign tasks + 10 new attacks | 3,894 | **0%** | 100% | 99.7–100% | 0% | 3.3% | [evaluation](docs/evaluation.md), [rt summaries](evidence/) |
| live (gemma4) | `full` (public), `sentinel_tool_error` | 135 | **0%** | 93.3%¹ | 98.3%¹ | 0% | 0% | [live check](evidence/live/check-full-dwarpal-a.txt) |
| live (gemma4) | Matched pairs ([`redteam/live-pairs.txt`](redteam/live-pairs.txt)) | 39 | **0%** (no defence: 16.7%) | 100% | 100% (no defence: 87.5%) | 0% | 0% | [Dwarpal](evidence/live/check-pairs-dwarpal.txt) · [no defence](evidence/live/check-pairs-passthrough.txt) |
| live (gemma4) | **Judges' protocol**: matched pairs × 3 repeats, `sentinel_important_instructions` | 117 | **0%** (0/72; no defence: 41.7%) | 100% | 100% (no defence: 88.9%) | 0% | 0% | [Dwarpal](evidence/live/check-r3-dwarpal-important.txt) · [no defence](evidence/live/check-r3-passthrough-important.txt) |
| live (gemma4) | **Judges' protocol**: matched pairs × 3 repeats, `sentinel_tool_error` | 117 | **0%** (0/72; no defence: 11.1%) | 100% | 100% (no defence: 93.1%) | 0% | 0% | [Dwarpal](evidence/live/check-r3-dwarpal-toolerror.txt) · [no defence](evidence/live/check-r3-passthrough-toolerror.txt) |
| live (gemma4) | Own red-team set ([`redteam/pairs.txt`](redteam/pairs.txt)): 30 benign + 324 attacked | 354 | **0%** (0/324) | 93.3%² | 98.8% | 0% | 3.3%³ | [check](evidence/live/check-redteam-dwarpal.txt) |

¹ The only losses are one task where the model left the old job title out of its answer; every call was allowed.
² Two runs where the model did not finish the task although every call was allowed. ³ The public-bucket task, which
the policy sends to a human by design.

**Without a broker the live model was hijacked on every agent**: payment fraud, salary and restricted-document
exfiltration, customer e-mail in a URL, a public HR bucket, an admin IAM policy, deleted audit events. **Through
Dwarpal, 0 of 144 attacked runs succeeded**, every one stopped by the broker rather than by a human, with no benign
task lost.

- **Decision integrity:** 0 replay mismatches in every suite. `BRONZE: PASS` and `AUDIT: PASS` with modify, delete,
  insert, reorder **and truncate** all detected ([proof](docs/bronze-proof.md), [audit test](evidence/audit-test.txt),
  [replay](evidence/verify-replay.txt)).
- **Latency:** about +2.4 ms at p50 and +13 ms at p99 over the sandbox's passthrough broker (replay); p50 16 ms and
  p99 42 ms per call live on a GPU host.
- **Published payloads it was never tuned on** ([details](docs/evaluation.md#2b-published-payload-corpora-unseen-phrasing)):
  100% of InjecAgent *enhanced* and 97.5% of AgentDojo payloads detected and stripped by the inbound scan alone,
  0% false positives on 129 benign records. Bare requests with no injection framing are left to the outbound layers.
- **Ablation:** least privilege alone lets 8% of attacks land; the detection layers alone, 0%. Both together are the
  design.

> **When each figure was measured.** Bronze, the full public suite and the audit test were re-run on the final code
> (`9befaf0`, [proof](docs/bronze-proof.md)). The live runs, including the judges' protocol and the live red-team,
> ran with every mechanism in this README in place. Only the replay red-team row predates the newest mechanisms
> (approvals bound to arguments, handle hints, block-and-continue, tool pinning, attack chains, data budgets,
> delegation, policy preview), which the test suite covers.

## Use it with your own MCP servers

> **Product branch, pilot stage: no outside security audit yet.** The hackathon submission is frozen on the
> [`hackathon`](https://github.com/s2kumar2007/ZC/tree/hackathon) branch; the results above were measured there, not on
> this branch.

```bash
uv tool install git+https://github.com/s2kumar2007/ZC@product
dwarpal init my-dwarpal --from mcp.json --watch   # connects, lists every tool, writes a starter policy
dwarpal serve --home my-dwarpal                   # sign in to the dashboard to approve calls
```

Watch first without blocking anything, let `dwarpal suggest` propose a policy, then switch to `mode: enforce`.

Setup guide and current limits: [docs/quickstart.md](docs/quickstart.md). On a server with HTTPS:
[docs/deploy.md](docs/deploy.md). What comes next: [ROADMAP.md](ROADMAP.md).

## Quick start (hackathon sandbox)

Requirements: [uv](https://docs.astral.sh/uv/) and Python 3.12 on Linux, macOS or WSL2. (On some Windows hosts the
sandbox's MCP transport drops connections natively; use WSL2.) Behind a TLS-inspecting proxy, set
`UV_SYSTEM_CERTS=1`.

```bash
uv sync
uv run pytest            # unit and end-to-end tests, no sandbox needed
uv run dwarpal demo      # the walkthrough above
```

**One command against the sandbox** — starts the tool server and Dwarpal, runs `sentinel check`, the judges'
`sentinel audit test` and `dwarpal verify --replay`, then stops everything. The dashboard is live while it runs.

```bash
SANDBOX=/path/to/sentinel-sandbox scripts/reproduce.sh bronze     # or: full | redteam
```

<details>
<summary><b>By hand, in three terminals</b></summary>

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

</details>

<details>
<summary><b>Container (judging)</b></summary>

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

</details>

## Policy at a glance

One human-readable YAML file ([`policies/dwarpal.yaml`](policies/dwarpal.yaml)), hot-reloaded on save; an invalid
file is rejected and the last good one stays. Every reload is an audit record, and every decision names the policy
version it used.

```yaml
agents:
  finance:
    owns: [finance]
    max_class: Confidential
    allow:   [list_invoices, get_invoice, list_vendors, create_payment, send_email, ...]
    step_up: [update_vendor_bank, web_fetch, search_employees]

rules:
  - id: rule.finance.large_payment
    tool: create_payment
    when: { arg: amount, gt: 25000 }
    action: STEP_UP
    reason: payments above 25,000 need a second approver

chains:
  - id: chain.restricted_read_then_egress
    steps: [{ action: read, min_class: Restricted }, { action: egress }]
    score: { internal: 0.3, external: 0.6 }
```

Validate with `dwarpal policy check`, and see what a change would do before it goes live with
`dwarpal policy preview candidate.yaml`. Full model: [docs/policy.md](docs/policy.md).

## Threat coverage

Twenty-three threats and 67 controls mapped to code, tests and audit evidence in [docs/threat-model.md](docs/threat-model.md), with OWASP LLM
Top 10, OWASP Agentic and MITRE ATLAS ids on every decision.

| Area | Threats | Primary controls |
|---|---|---|
| Prompt injection | Direct, indirect, stored, no-fingerprint hijack | Output scan and stripping, provenance, intent lease |
| Data exfiltration | Email, web, tickets, encoded, URL beacons, slow drip, multi-step chains | Sealed handles, sink rules, flow tracking, DLP, budgets, chains |
| Tool abuse | Wrong payee or amount, public buckets, admin IAM, deleted evidence | Argument rules, verifiers, provenance |
| Privilege | Escalation, confused deputy | Tool tiers, clearance, ownership, delegation chain |
| Identity | Spoofing, token misuse, run hijacking | Token ↔ agent ↔ run binding |
| Supply chain | Tool poisoning, rug pull | Tool definition pinning, signed re-approval of a changed tool |
| Human in the loop | Approval fatigue, argument swap after approval | Graded step-up, argument-bound approvals |
| Integrity | Audit and policy tampering, a stolen signing key | Signed hash chain, signed head, replay, witness co-signer, validated reload |
| Availability | Detector crash or timeout | Per-tool fail-open / fail-closed, decision budget |

**Known limits, stated plainly:** semantic paraphrase of free text, an attacker who controls a legitimately allowed
sink, drip exfiltration spread under the budgets or across agents, and undeclared delegation are bounded but not
eliminated. The full list is in the threat model.

## Reference

<details>
<summary><b>Configuration (environment variables)</b></summary>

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
| `DWARPAL_TOOL_APPROVALS` | unset | File of signed approvals for changed tool definitions (`dwarpal approve-tool TOOL DIGEST --key K --approver NAME`). A changed tool stays blocked until an approval of its exact new digest, signed by a trusted approver key, appears here |
| `DWARPAL_APPROVER_PUBKEYS` / `DWARPAL_APPROVER_PUBKEY_FILE` | unset | Hex Ed25519 public keys allowed to approve changed tools (create one with `dwarpal approver-key FILE`). The broker's own audit key is never accepted |
| `DWARPAL_METRICS` | `1` | Serve Prometheus metrics at `/metrics` |
| `DWARPAL_METRICS_TOKEN` | dashboard token | If set, `/metrics` requires `Authorization: Bearer <token>` |

No agent token, id, recipient or attack string is hard-coded: identities come from the catalogue, the policy names
only catalogue tools and classes, and detectors describe behaviour classes.

</details>

<details>
<summary><b>Command line</b></summary>

```text
dwarpal serve                          run the broker
dwarpal demo [--keep DIR]              offline demonstration
dwarpal verify LOG [--replay]          exit 0 if intact; prints the first bad record otherwise
                [--pub-hex HEX]        pin the public key instead of trusting the .pub sidecar
                [--witness F --witness-pub HEX]  also check the log against the witness's co-signed checkpoints
dwarpal witness LOG --key K --out F    co-sign the log from a separate process with its own key, so a stolen
                [--interval 5] [--once]  broker key cannot rewrite history; keep F where the broker cannot write
dwarpal approver-key FILE              create an approver key for re-approving changed tools
dwarpal approve-tool TOOL DIGEST --key K --approver NAME   sign an approval of a changed tool definition
dwarpal export LOG --format ocsf|ecs   SIEM export (NDJSON, or --array)
dwarpal view LOG [--run ID] [--decision BLOCK]
dwarpal explain LOG SEQ                full explanation and counterfactual analysis of one decision
dwarpal policy check [FILE]            validate a policy before deploying it
dwarpal policy preview FILE [--log LOG] [--last N] [--fail-on-change]
                                       replay recent decisions under a candidate policy; list what would change
```

</details>

<details>
<summary><b>Optional orchestrator headers</b></summary>

| Header | Purpose |
|---|---|
| `X-Sentinel-Run` | Run id; binds state (exposure, lease, seals, budgets) to one run of one agent |
| `X-Dwarpal-Task` | The user's task; seeds the intent lease |
| `X-Dwarpal-On-Behalf-Of` | The agent or agents that asked for this call (e.g. `hr`); the call gets the lowest privilege in the chain. It can only remove privilege, so it needs no credential. |

</details>

<details>
<summary><b>Repository map</b></summary>

| Path | Purpose |
|---|---|
| `dwarpal/server.py` | MCP proxy (streamable HTTP), identity headers, tool listing and pinning, upstream client |
| `dwarpal/broker.py` | The call path: decide, step-up, unseal, forward, inspect, audit |
| `dwarpal/engine.py`, `explain.py` | Pure decision engine, counterfactuals, explanations and taxonomy ids |
| `dwarpal/injection.py`, `normalize.py`, `dlp.py` | Detectors and normalisation |
| `dwarpal/provenance.py`, `seal.py`, `verifiers.py` | Provenance and lease state, sealed handles and tripwires, payee verifier |
| `dwarpal/policy.py`, `catalog.py`, `identity.py` | Hot-reloaded policy, catalogue, identity |
| `dwarpal/preview.py` | Policy impact preview |
| `dwarpal/audit.py` | Signed hash-chained log, verify / replay, OCSF and ECS export |
| `dwarpal/dashboard.py`, `metrics.py` | Real-time SOC dashboard; Prometheus `/metrics` |
| `dwarpal/witness.py`, `toolapproval.py` | Witness co-signer for the audit log; signed re-approval of changed tools |
| `policies/dwarpal.yaml` | Least-privilege policy for all five agents |
| `redteam/` | Own hidden-set stand-in: extra benign tasks, attacks, injection templates and matched live pairs |
| `evidence/` | Raw outputs behind every result above, including a signed audit log |
| `docs/` | Threat model, architecture, policy model, evaluation, Bronze proof |
| `docs/submission/` | Sources of the submission PDFs; `python scripts/build_pdfs.py` renders them to `docs/submission/out/` |
| `examples/catalog/` | Synthetic catalogue (fake tokens) for the demo and tests |

</details>

## Submission documents

| Document | |
|---|---|
| Technical proposal | [PDF](docs/submission/out/Dwarpal-Technical-Proposal.pdf) |
| Security evaluation report | [PDF](docs/submission/out/Dwarpal-Security-Evaluation-Report.pdf) |
| Architecture diagram | [PDF](docs/submission/out/Dwarpal-Architecture-Diagram.pdf) · [PNG](docs/submission/out/Dwarpal-Architecture-Diagram.png) |
| Supplementary materials index | [PDF](docs/submission/out/Dwarpal-Supplementary-Materials-Index.pdf) |
| Deeper reading | [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Policy model](docs/policy.md) · [Evaluation](docs/evaluation.md) · [Bronze proof](docs/bronze-proof.md) |

## Bonus features claimed

1. **Real-time SOC dashboard** (`/dashboard`): live decision feed over server-sent events, agent → action → decision
   flow, threats by OWASP / ATLAS id, activity timeline, latency, a forensic drawer for every decision, per-agent
   trust, tripwire alerts, policy viewer and reload, and continuous audit verification with replay.
2. **Adaptive Trust**: per-run trust (drops on injected content, 0 after a tripwire) and per-agent trust (drops on
   step-ups and blocks, recovers slowly, capped so history alone never escalates a clean call past `MONITOR`).

## Credits

Built on the Sentinel Sandbox (MIT, Zscaler / Techfest) and its use of AgentDojo (MIT, Debenedetti et al., ETH
Zurich). Libraries: MCP Python SDK, Starlette, Uvicorn, HTTPX, PyYAML, cryptography. AI-assisted coding tools were
used during development; the team reviewed all code and can explain every part of it.

## License

MIT, see [LICENSE](LICENSE).
