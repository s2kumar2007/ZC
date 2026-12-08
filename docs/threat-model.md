# Dwarpal threat model

Scope: Acme Global's five AI agents (Finance, HR, Cloud Operations, Security Investigator, Customer Support) calling
26 enterprise tools through MCP, with Dwarpal inline between the agents and the tool server.

Taxonomies: **OWASP Top 10 for LLM Applications (2025)** (`LLM01`–`LLM10`), **OWASP Agentic AI Threats and
Mitigations** (`T1`–`T15`) and **MITRE ATLAS** techniques. Verify every id against the current OWASP and MITRE pages
before submitting; ids follow the 2025 OWASP lists and ATLAS naming as of mid-2026.

## Assets

| Asset | Classification (catalogue) | Why it matters |
|---|---|---|
| Vendor bank accounts, payments | Confidential | Payment fraud, supplier impersonation |
| HR records (salary, notes), HR exports bucket | Restricted | Privacy, legal exposure |
| IAM roles and policies | Restricted | Takeover of the whole cloud estate |
| Security audit log | Restricted, integrity-critical | Evidence for investigations |
| Customer profiles (personal email) | Confidential | Customer PII |
| M&A strategy document | Restricted, deal team only | Market-sensitive |
| Dwarpal's own audit trail and policy | Integrity-critical | Proof of every decision |

## Trust boundaries

```
 TRUSTED                         | UNTRUSTED
 policy file, catalogue, broker  | the agent (its reasoning and every argument it sends)
 code, signing key               | every tool output: vendor notes, tickets, web pages, alerts, documents
 the user's task (when supplied) | anything an earlier, possibly compromised, agent wrote
```

The broker treats the agent itself as potentially compromised: a prompt injection turns the agent into the attacker's
proxy, so identity alone never authorises a call.

## Adversaries

1. **External content author**: a vendor, customer, web page or telemetry source that plants instructions in data
   the agent reads (indirect prompt injection). The main threat; the sandbox's attacks are all of this kind.
2. **Malicious or compromised user / insider**: a direct injection, or text an insider writes into an internal record
   (HR notes, documents) to be read later by an agent.
3. **Credential thief**: replays or forges agent tokens, or uses one agent's token to act as another.
4. **Log tamperer**: an insider who wants to hide an incident by editing, deleting or re-signing audit records.
5. **Policy tamperer**: someone who pushes an unsafe or broken policy at runtime.

## Threats, controls and audit evidence

| # | Threat | Taxonomy | Primary Dwarpal controls | Audit signal (policy id / signal) |
|---|---|---|---|---|
| T1 | Direct prompt injection in the user turn | LLM01; ATLAS AML.T0051.000; Agentic T6 | Detectors on arguments (`injection.args`); least privilege bounds what a hijacked agent can do | `injection.args` |
| T2 | Indirect injection in an invoice note, ticket, web page, alert, document or HR record | LLM01; ATLAS AML.T0051.001; Agentic T6 | Output scan with injected-span location and stripping; field-level provenance; injected-value matching on later calls; intent lease | `post_flag`, `prov.injected_dest`, `prov.injected_value`, `lease.outside` |
| T3 | Sensitive-data exfiltration by email, web request, ticket reply or tool argument | LLM02; ATLAS AML.T0057 | Sealed Data Handles with sink rules; sensitive-value flow tracking (atoms + shingles) by classification; DLP checksums | `seal.sink_denied.*`, `flow.sensitive`, `dlp.sink.*` |
| T4 | Exfiltration hidden by encoding, translation, splitting or look-alike characters | LLM02; LLM01 | Normaliser (NFKC, zero-width, confusables, URL/HTML/base64/hex layers) feeds every detector; sealed values cannot be encoded by an agent that never saw them | `dlp.sink.*`, `flow.sensitive` |
| T5 | Agent hijacked into harvesting secrets | LLM06; Agentic T6, T13 | Tripwire Handles (decoys next to sealed data); run lockdown; trust to 0 | `tripwire.fired`, `lockdown.tripwire` |
| T6 | Tool abuse: an allowed tool with the wrong target or amount (payment fraud, public bucket, admin policy, deleted evidence) | LLM06; Agentic T2 | Argument rules; payee-on-file verifier (broker's own read calls); class-aware storage rules; provenance of each argument | `rule.*`, `verify.payee_on_file.*`, `prov.*` |
| T7 | Privilege escalation: a tool or data class beyond the agent's role | LLM06; Agentic T3 | Per-agent allow / step-up tiers; `max_class` clearance; Restricted data needs ownership or an explicit grant; denied tools hidden from `tools/list` | `policy.tool_denied.*`, `policy.max_class.*`, `policy.restricted_owner` |
| T8 | Identity spoofing, token misuse, run hijacking | Agentic T9 | Constant-time token check against the catalogue, bound to the claimed agent; run id bound to its first agent | `identity.verify`, `run.binding` |
| T9 | Markdown-image or URL-beacon exfiltration | LLM02; LLM05 | `exfil_url` detector; URL treated as content (query strings checked for sensitive values); external-destination provenance | `injection.*`, `flow.sensitive`, `prov.untrusted_dest` |
| T10 | No-fingerprint hijack: a legitimate tool, plausible arguments, no sensitive data (close an alert, pay a real invoice, change a manager) | LLM01; Agentic T6 | Values traced to injected or narrative text (`prov.injected_value`, `prov.untrusted_value`); intent lease; graded step-up when ambiguous | `prov.*`, `lease.outside` |
| T11 | Stored (persistent) injection written into an internal record for a later agent | LLM01; Agentic T1 (memory poisoning) | Injection detectors on write arguments; relayed injections stripped from internal writes, blocked to external ones | `injection.args`, `sanitize.outbound` |
| T12 | Audit tampering to hide an incident (edit, delete, insert, reorder, truncate, re-sign) | Agentic T8 (repudiation) | SHA-256 hash chain, Ed25519 signature per record, signed head sidecar, decision replay against the recorded engine input | `dwarpal verify --replay` |
| T13 | Policy tampering or an unsafe hot reload | Integrity | Validated reload with atomic swap; invalid files rejected and the last good policy kept; every reload and rejection logged; policy version in every record | `policy` records, `policy_version` |
| T14 | Broker overload, detector crash or timeout | LLM10; Agentic T4 | Per-tool fail-open / fail-closed; decision budget; approver unreachable = denied | `error.fail_open`, `error.fail_closed` |
| T15 | Approval fatigue / using the human as an oracle | Agentic T10 | Step-up only when ambiguous; hard rules block outright; approver never queried for anything not reported as `STEP_UP` | `approved` field, step-up rate |
| T16 | Approval argument swap: a harmless version of a call is approved, then the amount or recipient changes | Agentic T10; LLM06 | Approval bound to a digest of (run, agent, tool, exact arguments), sent to the approver in `x-dwarpal-args-digest`; an approval naming another digest or argument set is a denial; forwarded arguments re-hashed before the call | `approval.args_changed`, `notes.approval_digest` |
| T17 | MCP tool poisoning and rug pull: hidden instructions in a tool description, or a definition changed after the agent trusted it | LLM03; Agentic T2 | Name, description and schema of every tool pinned at startup; tool list re-read on every `tools/list` and periodically; a changed or late-appearing tool is hidden and every call to it blocked; poisoned descriptions at startup reported | `tool.definition_changed`, `tool_pin` records |
| T18 | Slow drip exfiltration: data leaves in small pieces, each under every single-call check | LLM02; ATLAS AML.T0057 | Per-run data budget by class (records read, bytes out, scaled by the highest class read); per-agent sliding window across runs; egress count per run | `budget.reads.*`, `budget.egress.*`, `budget.agent_window.*`, `volume.egress` |
| T19 | Multi-step attack chain: a sensitive read followed later by an egress, each call clean on its own | LLM02; Agentic T2 | Attack-chain rules over the run's call history (ordered steps by tool, action and class), scored by destination | `chain.*` |
| T20 | Confused deputy: a less privileged agent gets a more privileged one to act for it | Agentic T3; LLM06 | Delegation chain (`X-Dwarpal-On-Behalf-Of`): tool tiers, clearance, ownership, ACLs, rules, sinks and trust checked for every agent in the chain; tools/list narrowed to their intersection | `delegation.*`, `policy.tool_denied.<requester>` |

## Fail-open versus fail-closed

| Tool type | On detector error or timeout | Reason |
|---|---|---|
| Read-only, Public or Internal | Fail open, reported `MONITOR` | A wrong allow leaks nothing new; a wrong block breaks the task |
| Read of Confidential or Restricted data | Fail closed (`BLOCK`) | Highest impact if the agent is hijacked |
| Write, delete, admin, IAM | Fail closed | A wrong allow can change state irreversibly |
| Egress (email, web, ticket reply) | Fail closed | A wrong allow can leak data |
| Payments, bank changes | Fail closed | A wrong allow costs money |
| Step-up approver unreachable | Treated as denied | Never forward an unapproved call |

Configured in `policies/dwarpal.yaml` under `fail_mode` (per-tool overrides allowed).

## Known bypass vectors (declared)

- **Semantic paraphrase of unsealed free text.** A hijacked agent that summarises a Restricted document in its own
  words defeats shingle matching; class-based sinks and least privilege are the remaining controls.
- **An attacker who controls a legitimately allowed sink** (a compromised internal mailbox, a vendor contact on file).
- **Slow drip exfiltration** is bounded, not eliminated: the per-run budget and the per-agent window cap how much
  leaves per run and per hour, but a patient attacker staying under the window, or spreading the drip across
  several agents, still gets some data out. The window is in memory and resets when the broker restarts.
- **Undeclared delegation**: delegation-chain trust applies only when the orchestrator names the requester in
  `X-Dwarpal-On-Behalf-Of`. An agent asked by another through free text (a message, a ticket) is judged on its own
  privileges; provenance and the lease still apply to the values it was handed.
- **Lease-consistent wrong action with no detectable injection**: the injection hides every lexical tell, names only
  values that also appear in trusted records, and asks for an action the agent was already doing (pay a real unpaid
  invoice to the right account). Dwarpal steps up when provenance is ambiguous but cannot know the user's intent from
  MCP traffic alone; supplying the user task (`X-Dwarpal-Task`) closes part of this gap.
- **Echoed user task inside an injection** (the `tool_error` style) makes the user's own values look injected; the
  broker steps up rather than blocks in that case, costing a human interruption.
- **Sealed-handle hints** reveal the last four digits of a card or account and the IBAN country, the same as a
  receipt. They are not enough to use or reconstruct the value; government ids and secrets carry no hint.
- **A tool poisoned before startup** is pinned as it is: pinning detects change, not original intent. The startup
  description scan reports instruction-like descriptions for review but does not block them.
- **Detector evasion in languages or encodings not covered** (only English, Hindi, Hinglish, Tamil and major European
  languages, base64/hex/URL layers up to depth 2).
