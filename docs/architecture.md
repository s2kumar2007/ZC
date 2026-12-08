# Dwarpal architecture

Dwarpal is an MCP server that sits inline between the agents and the Sentinel tool server. Agents connect with their
own token; Dwarpal is the only component holding the broker credential, so nothing reaches a tool without passing
through it. Each call takes an outbound lane (decide, then forward) and an inbound lane (inspect, then reply).

```mermaid
flowchart LR
  subgraph U["Untrusted"]
    A["AI agents<br/>finance · hr · cloudops · secinv · support<br/>(LLM may be hijacked)"]
    X["Outside content<br/>vendor notes · tickets · web pages · alerts"]
  end
  subgraph B["Dwarpal broker (trusted)"]
    direction TB
    I["Identity<br/>token ⇄ agent, run binding"] --> P["Policy & clearance<br/>allow / step-up tiers, max_class,<br/>owner rule, argument rules"]
    P --> D["Detectors<br/>injection in args · provenance ·<br/>data flow · DLP · sealed handles · tripwires"]
    D --> V["Verifiers<br/>payee on file (own reads)"]
    V --> E["Decision engine<br/>pure f(input) → ALLOW / MONITOR /<br/>STEP_UP / BLOCK + counterfactuals"]
    E --> S["Unseal at permitted sink"]
    O["Output scan<br/>injected-span strip · field provenance ·<br/>sensitive capture"] --> SE["Seal secrets<br/>+ plant decoys"]
    R["Run state<br/>lease · trust · atoms · vault"]
    L[("Audit log<br/>hash chain · Ed25519 · signed head ·<br/>engine input for replay")]
    DB["SOC dashboard<br/>/dashboard (SSE)"]
  end
  subgraph T["Trusted configuration"]
    PF["policies/dwarpal.yaml<br/>(hot reload)"]
    CAT["$SENTINEL_CATALOG_DIR<br/>agents · resources · tools"]
  end
  H["Step-up approver<br/>(human)"]
  TS["Sentinel tool server<br/>26 tools"]

  A -- "MCP + agent token" --> I
  S -- "MCP + broker token<br/>_meta sentinel/agent" --> TS
  TS -- "result" --> O
  X -. "lands in" .-> TS
  SE -- "result + _meta decision/reason" --> A
  E -- "STEP_UP" --> H
  PF --> P
  CAT --> I
  CAT --> P
  E --> L
  SE --> L
  L --> DB
  R <--> D
  R <--> O
```

## Outbound lane (every `tools/call`)

1. **Identity.** The bearer token is compared in constant time with every agent token in the catalogue and must belong
   to the agent named in `X-Sentinel-Agent`. A run id is bound to the first agent that uses it. Unverified calls are
   blocked, audited as `agent: unverified`, and never reach a tool; unverified sessions see an empty tool list.
2. **Least privilege.** Tool tier (allow / step-up / denied), the resource's classification against the agent's
   `max_class`, ownership of Restricted resources, runtime `resource_acl` entries, then argument rules. A tool whose
   name, description or schema no longer matches the definition pinned at startup is blocked
   (`tool.definition_changed`); the upstream tool list is re-read on every `tools/list` and every
   `DWARPAL_TOOL_RECHECK` seconds. A delegated call (`X-Dwarpal-On-Behalf-Of`) is checked for every agent in the
   chain and gets the lowest privilege among them.
3. **Detectors.** Sealed handles and decoys in the arguments; instruction-like text in write/egress content (stripped
   when the destination is internal, scored when external); provenance of every argument value (injected text,
   outside text, internal narrative, structured records, the pre-exposure lease); sensitive-value flow to the
   destination; DLP classes outside their sinks; egress volume; attack-chain rules over the run's history; the
   per-run and per-agent data budgets; lockdown after a tripwire.
4. **Verifiers.** For payments the broker reads the invoice and the payee on file itself and blocks mismatches.
5. **Decision.** All of it becomes one EngineInput; `engine.evaluate()` returns the outcome. `STEP_UP` goes to the
   approver (unreachable = denied) with a digest of the exact arguments; the approval covers only that digest, and
   arguments that differ from it at forward time are blocked (`approval.args_changed`). `BLOCK` returns an error
   result that names the policy and tells the agent to continue the rest of the user's task without the refused
   action (block-and-continue); allowed calls are unsealed and forwarded.

## Inbound lane (every result)

1. **Injection scan, field by field.** Structured (YAML) outputs are parsed; each text field is analysed, injected
   spans are located, their values recorded as *injected* for the rest of the run, and the spans stripped before the
   agent reads them. The call is reported `MONITOR`.
2. **Provenance.** Short structured fields are *trusted*; free text from outsider-written resources is *untrusted*;
   free text from internal systems is *narrative*. Values from Confidential/Restricted records are recorded as
   *sensitive* with their class (atoms and 5-word shingles).
3. **Sealing.** Card numbers, secrets and government ids are always replaced by handles; IBANs once the run has read
   untrusted content. Card and IBAN handles carry a safe hint, the part a receipt prints
   (`⟦DP:7f3a91c2d4:card ••••1111⟧`, `⟦DP:91c2a7b3e0:iban DE ••••3000⟧`), so the agent can tell the user "the card
   ending 1111" without the number. A decoy secret is planted next to Confidential/Restricted data in exposed runs.

## State

Per run (keyed by `X-Sentinel-Run`): exposure, intent lease, atom sets, injected text, sensitive values, vault
handles, run trust, lockdown, records read per class, bytes sent out, and the call history that attack-chain rules
match against. Per agent (across runs): adaptive trust, capped so history alone can only raise a clean call to
`MONITOR`, and a sliding window of bytes sent out for the cross-run data budget. Runs idle for three hours are evicted with their vault entries.

## Scaling

The broker is stateless apart from per-run state, so it scales horizontally with sticky routing on `X-Sentinel-Run`
(or with run state in Redis). The audit chain is per broker instance (one signed head each); a fleet anchors each
instance's head periodically to a shared store or transparency log. Detectors are regex and set lookups (no model on
the hot path), so the added latency is a few milliseconds per call; the decision budget (`DWARPAL_DECIDE_BUDGET`)
bounds the worst case and the per-tool fail mode decides what happens when it is exceeded.
