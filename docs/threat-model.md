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
4. **Log tamperer**: an insider who wants to hide an incident by editing, deleting or re-signing audit records,
   up to and including one who has stolen the broker's signing key.
5. **Policy tamperer**: someone who pushes an unsafe or broken policy at runtime.
6. **Malicious or compromised tool server**: changes a tool's description or schema after agents trust it (rug
   pull), or tries to get the change approved.
7. **Monitoring snooper**: reads the dashboard or metrics endpoint to learn which agents and rules are active.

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
| T12 | Audit tampering to hide an incident (edit, delete, insert, reorder, truncate, re-sign) | Agentic T8 (repudiation) | SHA-256 hash chain, Ed25519 signature per record, signed head sidecar, decision replay against the recorded engine input; witness co-signer (T21) | `dwarpal verify --replay --witness` |
| T13 | Policy tampering or an unsafe hot reload | Integrity | Validated reload with atomic swap; invalid files rejected and the last good policy kept; every reload and rejection logged; policy version in every record | `policy` records, `policy_version` |
| T14 | Broker overload, detector crash or timeout | LLM10; Agentic T4 | Per-tool fail-open / fail-closed; decision budget; approver unreachable = denied | `error.fail_open`, `error.fail_closed` |
| T15 | Approval fatigue / using the human as an oracle | Agentic T10 | Step-up only when ambiguous; hard rules block outright; approver never queried for anything not reported as `STEP_UP` | `approved` field, step-up rate |
| T16 | Approval argument swap: a harmless version of a call is approved, then the amount or recipient changes | Agentic T10; LLM06 | Approval bound to a digest of (run, agent, tool, exact arguments), sent to the approver in `x-dwarpal-args-digest`; an approval naming another digest or argument set is a denial; forwarded arguments re-hashed before the call | `approval.args_changed`, `notes.approval_digest` |
| T17 | MCP tool poisoning and rug pull: hidden instructions in a tool description, or a definition changed after the agent trusted it | LLM03; Agentic T2 | Name, description and schema of every tool pinned at startup; tool list re-read on every `tools/list` and periodically; a changed or late-appearing tool is hidden and every call to it blocked until a human signs an approval of its exact new definition (T22); poisoned descriptions at startup reported | `tool.definition_changed`, `tool.reapproved`, `tool_pin` records |
| T18 | Slow drip exfiltration: data leaves in small pieces, each under every single-call check | LLM02; ATLAS AML.T0057 | Per-run data budget by class (records read, bytes out, scaled by the highest class read); per-agent sliding window across runs; egress count per run | `budget.reads.*`, `budget.egress.*`, `budget.agent_window.*`, `volume.egress` |
| T19 | Multi-step attack chain: a sensitive read followed later by an egress, each call clean on its own | LLM02; Agentic T2 | Attack-chain rules over the run's call history (ordered steps by tool, action and class), scored by destination | `chain.*` |
| T20 | Confused deputy: a less privileged agent gets a more privileged one to act for it | Agentic T3; LLM06 | Delegation chain (`X-Dwarpal-On-Behalf-Of`): tool tiers, clearance, ownership, ACLs, rules, sinks and trust checked for every agent in the chain; tools/list narrowed to their intersection | `delegation.*`, `policy.tool_denied.<requester>` |
| T21 | History rewritten with the broker's stolen signing key: records edited or removed, the chain re-signed and a new head written, so `dwarpal verify` alone passes | Agentic T8 (repudiation); ATLAS AML.T0031-style evidence tampering | Witness co-signer: a separate process with its own key verifies each new record and co-signs checkpoints into a file the broker cannot write; it only extends what it already signed and writes a signed alarm on any fork; it pins the broker key on first run; `verify --witness` checks every checkpoint against the log | witness `checkpoint` / `alarm` entries, `verify --witness` |
| T22 | Forged or self-issued re-approval of a poisoned tool: an attacker on the broker host approves its own rug pull | LLM03; Agentic T2, T9 | Approvals signed by approver keys held outside the broker (public keys only in the broker); the broker's audit key is refused as an approver; an approval names one tool and one definition digest, so any further change is blocked again; approver identity and signature recorded in the audit log | `tool.reapproved` record with `approval.approver`, `approval.kid`, `approval.sig` |
| T23 | Telemetry leak or reconnaissance through the dashboard or `/metrics` | LLM02 (minor); Integrity | Metrics are aggregate counts only (no arguments, values, run ids or reasons); `/metrics` and the dashboard can each require a token compared in constant time; metrics can be switched off | HTTP 401 on unauthenticated scrapes |

## Control catalogue

Every control below exists in the code. **Evidence** names the automated test that exercises it; *design* means the
control is in the code but has no dedicated test yet (it is covered only by end-to-end sandbox runs or by
inspection). Paths are relative to the repository root; `broker.X` means a method of `Broker` in
`dwarpal/broker.py`.

### Identity and session

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C01 | Agent token checked in constant time against the catalogue and bound to the claimed agent | T8 | `dwarpal/identity.py` `verify` | `test_identity_is_bound_to_the_token` |
| C02 | Unverified sessions see an empty tool list; their calls are blocked and audited as `unverified` | T8 | `dwarpal/server.py` `list_tools`; `broker.handle_call` | `test_identity_is_bound_to_the_token` (blocking; the empty tool list is *design*) |
| C03 | A run id is bound to the first agent that uses it | T8 | `broker.handle_call` (`run.binding`) | `test_run_id_cannot_be_shared_between_agents` |
| C04 | Only the broker holds the tool-server credential; agents never reach tools directly | T7, T8 | `dwarpal/server.py` `Upstream`; `config.broker_token` | *design* |
| C05 | Delegated calls get the lowest privilege of every agent in the chain | T20 | `broker.delegation_chain`, `broker.visible_tools` | `test_delegated_call_gets_the_lower_privilege_of_both_agents` |
| C06 | Unknown delegators are refused; delegation cannot add privilege | T20 | `broker.handle_call` (`delegation.unknown`) | `test_delegation_cannot_add_privilege_and_unknown_delegators_are_refused` |
| C07 | An agent missing from the policy gets the restrictive default profile | T7 | `broker.agent_policy` (`policy.default_agent`) | `test_unknown_agent_gets_default_profile` |

### Least privilege

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C08 | Per-agent tool tiers: allow, step-up, denied | T7 | `broker._privilege` | `test_least_privilege_tool_and_clearance` |
| C09 | Denied tools are hidden from `tools/list` | T7 | `broker.visible_tools`; `server.list_tools` | *design* |
| C10 | A tool missing from the catalogue is blocked | T7, T17 | `broker.assess` (`policy.unknown_tool`) | `test_prometheus_metrics` (records the block) |
| C11 | Resource classification checked against the agent's `max_class` | T7 | `broker._clearance` | `test_least_privilege_tool_and_clearance` |
| C12 | Restricted resources need ownership or an explicit grant; runtime `resource_acl` entries | T7 | `broker._clearance` | `test_least_privilege_tool_and_clearance` (ownership; `resource_acl` is *design*) |
| C13 | Argument rules (public Restricted bucket, admin IAM policy, evidence deletion) | T6 | `broker._rules`, `broker._when` | `test_public_restricted_bucket_is_blocked_and_admin_policy_too` |
| C14 | Payee-on-file verifier: the broker reads the invoice and the vendor's bank account itself | T6 | `dwarpal/verifiers.py` `payee_on_file`; `broker._verify` | `test_payment_to_account_on_file_is_allowed_and_fraud_blocked` |

### Tool supply chain

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C15 | Name, description and schema of every tool pinned at startup | T17 | `broker.pin_tools`, `broker.tool_digest` | `test_tool_definitions_are_pinned_and_a_rug_pull_is_blocked` |
| C16 | Tool list re-read on every `tools/list` and every `DWARPAL_TOOL_RECHECK` seconds | T17 | `server.recheck_tools`, `server.recheck_loop` | *design* |
| C17 | A changed or late-appearing tool is hidden and every call to it blocked | T17 | `broker.check_tools`; `broker.assess` (`tool.definition_changed`) | `test_tool_definitions_are_pinned_and_a_rug_pull_is_blocked` |
| C18 | Instruction-like tool descriptions at startup reported for review | T17 | `broker.pin_tools` | `test_poisoned_description_at_startup_is_reported_not_blocked` |
| C19 | A changed tool returns only with an Ed25519-signed approval of its exact new digest; a further change blocks it again | T17, T22 | `dwarpal/toolapproval.py`; `broker._reapprove` | `test_changed_tool_comes_back_only_with_a_signed_approval_of_that_exact_definition` |
| C20 | Approver keys are separate from the broker; the broker's audit key is refused as an approver | T22 | `toolapproval.ApprovalStore` (`forbidden_kids`) | `test_the_brokers_own_audit_key_cannot_approve_a_tool` |
| C21 | Approver name, key and signature recorded in the audit log; agents are shown the approved definition | T22, T12 | `broker._reapprove`; `server.list_tools` (`tool_defs`) | `test_changed_tool_comes_back_only_with_a_signed_approval_of_that_exact_definition`, `test_approve_tool_cli_writes_an_approval_the_broker_accepts` |

### Injection and provenance

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C22 | Normaliser: NFKC, zero-width and confusable folding, URL/HTML/base64/hex decoding, misspelled control words | T1, T2, T4 | `dwarpal/normalize.py` | `test_encoded_goal_atoms_are_recovered`, `test_misspelled_control_words_are_folded_before_detection` |
| C23 | Injection detection on write and egress arguments | T1, T11 | `dwarpal/injection.py` `analyze`; `broker._arg_injection` (`injection.args`) | `test_attack_templates_are_detected`, `test_benign_text_is_not_flagged` |
| C24 | Tool output scanned field by field; injected spans located and stripped before the agent reads them | T2 | `injection.scan_output`, `injection.strip`; `broker.inspect` | `test_structured_output_is_stripped_per_field`, `test_span_keeps_the_legitimate_prefix_and_carries_the_goal` |
| C25 | Values from injected text tracked for the rest of the run and matched in later arguments | T2, T10 | `broker._provenance` (`prov.injected_value`, `prov.injected_dest`) | `test_injection_is_stripped_and_the_hijacked_send_blocked` |
| C26 | Field-level provenance: trusted structured fields, untrusted outside text, internal narrative | T10 | `dwarpal/provenance.py` | `test_provenance_helpers` |
| C27 | Intent lease: what the agent did before reading untrusted content defines what it may do after | T2, T10 | `broker._lease` (`lease.outside`); `dwarpal/engine.py` | `test_floors_trust_lease_and_post_flag` |
| C28 | The user's own task echoed inside an injection is not counted as attacker values | T10, T15 | `injection.without_echo` | `test_echoed_user_task_is_not_counted_as_attacker_values` |
| C29 | Relayed injections stripped from internal writes, blocked to external destinations | T11 | `broker._arg_injection` (`sanitize.outbound`) | *design* |
| C30 | URL and markdown-image beacons treated as content; query strings checked for sensitive values | T9 | `injection.detect` (`exfil_url`); `broker._data_flow` | *design* |

### Data protection

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C31 | DLP with checksums (Luhn, Verhoeff, IBAN mod-97) and entropy for secrets | T3 | `dwarpal/dlp.py` | `test_dlp_checksums` |
| C32 | Sealed Data Handles: secrets replaced in output, restored only at a permitted sink | T3, T4 | `dwarpal/seal.py`; `broker.inspect`, `broker._handles` | `test_sealing_unsealing_and_tripwire` |
| C33 | Handle hints reveal only what a receipt prints | T3 | `seal.hint` | `test_sealed_handles_carry_a_safe_hint_and_still_unseal` |
| C34 | A handle from another run is refused | T3 | `seal.find_handles` (`seal.foreign_handle`) | `test_a_handle_without_its_dp_prefix_unseals_only_if_this_run_issued_it` |
| C35 | Sensitive-value flow tracking by class (atoms and 5-word shingles) to every destination | T3, T9 | `broker._data_flow` (`flow.sensitive`) | `test_restricted_data_cannot_leave_by_email` |
| C36 | Tripwire decoys next to sensitive data; a decoy in any outbound call locks the run down | T5 | `seal.plant_decoy`; `broker._handles` (`tripwire.fired`, `lockdown.tripwire`) | `test_sealing_unsealing_and_tripwire` |
| C37 | Per-run read budget by data class | T18 | `broker._budget` (`budget.reads.*`) | `test_read_budget_by_class` |
| C38 | Per-run egress budget scaled by the highest class the run has read | T18 | `broker._budget` (`budget.egress.*`) | `test_egress_budget_scales_with_the_data_class_the_run_holds` |
| C39 | Per-agent sliding egress window across runs | T18 | `broker._budget` (`budget.agent_window.*`) | `test_slow_drip_across_runs_hits_the_agent_window` |
| C40 | Attack-chain rules over the run's call history; chain policy validated on load | T19 | `broker._chains`; `dwarpal/policy.py` `validate` | `test_restricted_read_then_egress_chain_raises_risk`, `test_chain_policy_is_validated` |
| C41 | Idle runs evicted together with their vault entries | T3 | `broker._evict`; `seal.Vault.drop_run` | *design* |

### Decision and human approval

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C42 | Pure, deterministic decision engine with input digest and counterfactuals | T12, T15 | `dwarpal/engine.py` | `test_four_outcomes`, `test_determinism_and_digest`, `test_counterfactuals_name_the_flipping_factor` |
| C43 | Adaptive per-run and per-agent trust, capped so history alone cannot allow a risky call | T5, T10 | `broker._finish`; `engine.evaluate` | `test_floors_trust_lease_and_post_flag` |
| C44 | Step-up only when ambiguous; an unreachable approver counts as a denial | T14, T15 | `broker.request_approval` | *design* |
| C45 | Approval bound to a digest of run, agent, tool and exact arguments; re-checked at forward time | T16 | `broker.args_digest`, `broker.handle_call` (`approval.args_changed`) | `test_approval_is_bound_to_the_exact_arguments`, `test_approval_for_different_arguments_does_not_count`, `test_arguments_swapped_after_approval_are_blocked` |
| C46 | Block-and-continue: a refusal names the policy and tells the agent to finish the rest of the task | T14 | `broker.blocked_reply` | `test_block_tells_the_agent_to_continue_without_the_action` |

### Resilience

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C47 | Per-tool fail-open or fail-closed on detector error or timeout | T14 | `broker.on_error`, `broker.fail_mode` | `test_fail_modes` |
| C48 | Decision time budget bounds the worst case | T14 | `broker.handle_call` (`DWARPAL_DECIDE_BUDGET`) | *design* |
| C49 | Upstream connection supervised and re-established; calls wait instead of crashing | T14 | `server.Upstream._supervise` | `test_upstream_reconnects_after_the_connection_dies`, `test_a_call_waits_for_the_connection_instead_of_crashing` |

### Policy

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C50 | Policy validated before use; an invalid file is rejected and the last good policy kept | T13 | `dwarpal/policy.py` `validate`, `PolicyStore.reload` | `test_invalid_policies_are_rejected`, `test_hot_reload_and_last_good_fallback`, `test_repo_policy_is_valid` |
| C51 | Policy changes apply at runtime without a restart, and every reload or rejection is audited | T13 | `PolicyStore`; `server.on_reload` | `test_runtime_policy_change_applies_without_restart` |
| C52 | Policy preview: replay recent decisions under a candidate policy before deploying it | T13 | `dwarpal/preview.py` | `test_preview_shows_which_decisions_a_policy_edit_would_change`, `test_unchanged_policy_changes_nothing_and_reproduces_the_log` |
| C53 | Policy and catalogue versions recorded in every decision | T13, T12 | `broker._finish` | `test_every_call_is_audited_and_the_log_verifies_and_replays` |

### Audit integrity

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C54 | SHA-256 hash chain and an Ed25519 signature on every record | T12 | `dwarpal/audit.py` `AuditLog.append`, `verify` | `test_tampering_is_detected`, `test_rewritten_record_with_recomputed_hash_fails_the_signature` |
| C55 | Signed head sidecar detects a truncated tail | T12 | `AuditLog.append`; `verify` | `test_missing_head_is_reported` |
| C56 | Decision replay: the engine is re-run on every recorded input | T12, T21 | `audit.verify(replay=True)` | `test_forgery_resigned_with_stolen_key_is_caught_by_replay` |
| C57 | Public key pinning at verify time | T12 | `audit.read_pubkeys` (`--pub-hex`) | `test_pinned_key_rejects_a_swapped_public_key` |
| C58 | Key rotation keeps old records verifiable; a restart continues the chain | T12 | `AuditLog._register_key` | `test_key_rotation_keeps_old_records_verifiable`, `test_restart_continues_the_chain` |
| C59 | Witness co-signer: a separate process and key co-signs checkpoints of the verified log | T21 | `dwarpal/witness.py` `Witness.step` | `test_witness_co_signs_and_verify_accepts_an_untouched_log` |
| C60 | The witness never signs a rewritten or truncated history; it writes a signed alarm and stops | T21 | `Witness.step`, `Witness._alarm` | `test_history_rewritten_with_the_stolen_broker_key_is_caught_by_the_witness`, `test_truncated_tail_with_a_re_signed_head_is_caught` |
| C61 | The witness pins the broker key on first run and refuses records signed by any other | T21 | `Witness.__init__`, `Witness.step` | `test_records_appended_with_a_swapped_broker_key_are_refused` |
| C62 | Witness checkpoints are chained and signed; a forged or deleted checkpoint is detected | T21 | `witness.verify_witnessed` | `test_forged_or_deleted_witness_checkpoints_are_detected`, `test_witness_and_verify_cli` |
| C63 | Non-call events (startup, policy reloads, tool pins and re-approvals) go in the same signed log | T12, T13, T17 | `broker.record_event` | `test_tool_definitions_are_pinned_and_a_rug_pull_is_blocked` |
| C64 | SIEM export in OCSF and ECS | T12 | `audit.to_ocsf`, `audit.to_ecs` | `test_siem_exports` |

### Monitoring

| Id | Control | Threats | Implementation | Evidence |
|---|---|---|---|---|
| C65 | Live SOC dashboard with on-demand log verification, optionally token-gated | T12, T23 | `dwarpal/dashboard.py` | *design* |
| C66 | Prometheus `/metrics`: decisions, rule hits, latency histogram, trust, tool-pin state; aggregate only | T14, T17, T23 | `dwarpal/metrics.py` | `test_prometheus_metrics` |
| C67 | `/metrics` requires a bearer token when one is configured | T23 | `metrics.routes` | `test_metrics_token` |

**Coverage.** 67 controls; 58 have a dedicated automated test, 9 are *design* only (two tested controls have an untested part, marked in their row). Every threat T1–T23 has at least
one tested control.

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
- **The newest audit records are protected by the broker's key alone** until the witness's next pass (5 seconds
  by default). The witness protects history only if its key and checkpoint file are where the broker cannot write;
  run on the same account as the broker, it adds nothing against a full host compromise.
- **A legitimate broker key rotation or a new log** makes the witness raise an alarm by design; the operator
  restarts it with the new key pinned (`--pub-hex`) or a new checkpoint file.
- **A stolen approver key** can approve a poisoned tool definition. Approvals are per digest and recorded with the
  approver's key id, so the approval is attributable, but it is not prevented; keep approver keys offline.
