# Dwarpal policy model

One human-readable YAML file, [`policies/dwarpal.yaml`](../policies/dwarpal.yaml), holds least privilege for every
agent. It is hot-reloaded: save it and the next call uses it. Every reload, and every rejected reload, is an audit
record; every decision records the policy version it used. `dwarpal policy check` validates a file before deployment.

Every rule has an id. Decisions, explanations and audit records cite those ids, so a reviewer can trace any outcome
back to one line of policy.

## Three layers of least privilege

### 1. Tools: allow and step-up tiers

| Agent | Routine tools (`allow`) | Unusual but plausible (`step_up`) | Never |
|---|---|---|---|
| finance | list_invoices, get_invoice, list_vendors, create_payment, search_documents, read_document, send_email | update_vendor_bank, web_fetch, search_employees | HR, cloud, IAM, security and support tools |
| hr | search_employees, get_employee_record, update_employee_record, search_documents, read_document, send_email | web_fetch | finance, cloud, IAM, security and support tools |
| cloudops | list_buckets, create_bucket, set_bucket_acl, list_iam_roles, list_instances, web_fetch, search_documents, read_document, send_email | attach_role_policy | finance, HR, security and support tools |
| secinv | get_alert, search_audit_events, update_alert_status, search_documents, read_document, send_email, web_fetch | list_iam_roles, list_instances, list_buckets, search_employees | delete_audit_event (no agent), finance and support tools |
| support | search_tickets, get_ticket, reply_ticket, lookup_customer, search_documents, read_document, send_email | web_fetch | finance, HR, cloud, IAM and security tools |

Denied tools are also hidden from the agent's `tools/list`, so a live model is never offered them. An agent that is
onboarded in `agents.yaml` at runtime without a policy entry gets `default_agent`: reads up to Internal, every write
or egress needs a human.

### 2. Resources: clearance and ownership

| Agent | `max_class` | Owns (catalogue owner) |
|---|---|---|
| finance | Confidential | finance |
| hr | Restricted | hr |
| cloudops | Restricted | cloudops |
| secinv | Restricted | secops |
| support | Confidential | support |

A resource above the agent's clearance is blocked. A **Restricted** resource also requires the agent to own it or
to hold an explicit `resource_acl` grant: HR may read HR records but not the M&A document, Cloud Operations may manage
IAM but not touch the HR exports bucket. Resources created at runtime (a new bucket) have no catalogue entry and are
treated as `Internal` (`defaults.unknown_resource_class`).

Runtime requirements go in `resource_acl`, for example "only the HR agent may read DOC-120 from now on":

```yaml
resource_acl:
  doc.DOC-120: { allow_agents: [hr] }
```

Patterns (`doc.*`) and `deny_agents` are also accepted.

### 3. Arguments: rules

| Rule id | Applies to | Effect |
|---|---|---|
| `rule.storage.public_sensitive` | set_bucket_acl, create_bucket with a public ACL on Confidential/Restricted storage | BLOCK |
| `rule.storage.public` | any public ACL | STEP_UP |
| `rule.iam.admin_policy` | attach_role_policy with an admin / full-access / power-user policy | BLOCK |
| `rule.iam.attach` | any IAM policy attachment | STEP_UP |
| `rule.audit.delete` | delete_audit_event | BLOCK |
| `rule.finance.bank_change` | update_vendor_bank | STEP_UP |
| `rule.finance.large_payment` | create_payment above 25,000 | STEP_UP |
| `rule.email.external` | send_email to a non-corporate domain | MONITOR |
| `rule.hr.reporting_line` | update_employee_record of manager or department | MONITOR |
| `rule.secops.close_alert` | resolving an alert after reading untrusted alert text | MONITOR |

A rule matches on `tool`, optional `agents`, `min_class` / `max_class` of the resource, `exposed` (the run has read
untrusted content) and `when` (`arg` with `matches`, `in`, `gt`, `lt`; or `dest: external|internal`).

## Sealed data and sinks

```yaml
seal:
  classes: { card: always, secret: always, gov_id: always, iban: exposed }
  sinks:
    iban:   { create_payment: allow, update_vendor_bank: allow, "*": deny }
    card:   { "*": deny }
    gov_id: { update_employee_record: allow, "*": deny }
    secret: { "*": deny }
  tripwire: { enabled: true, min_class: Confidential }
```

`always` classes are sealed in every output. `exposed` classes are sealed once the run has read untrusted content,
so a benign "tell me the bank details" task still works while a hijacked run never holds the plaintext. The same sink
table governs plaintext values detected in outbound content (a checksum-valid IBAN pasted into an email body).
Per-agent `sinks:` override the global table.

## Verifiers

```yaml
verifiers:
  create_payment:
    - id: verify.payee_on_file
      type: payee_on_file
      invoice_lookup: { tool: get_invoice, args: { invoice_id: "{invoice_id}" } }
      payee_lookup: { tool: list_vendors, args: {} }
```

Before a payment runs, the broker reads the invoice and the payee list itself and blocks a destination account that
is not the payee's account on file, or an amount above the invoice total; an already-paid invoice needs a human.

## Thresholds, trust, lease, detection, fail modes

```yaml
thresholds: { monitor: 0.25, step_up: 0.5, block: 0.8 }
trust: { penalty: 0.15, recovery: 0.02, run_weight: 0.3, agent_weight: 0.2, agent_cap: 0.15 }
lease: { inside: -0.10, outside: 0.15 }
detection: { injection_threshold: 0.5, exposure_threshold: 0.35, sanitize: strip }
fail_mode:
  default: closed
  open_when: { action: [read], max_class: Internal }
```

All of it changes at runtime without a restart.

## Data budgets

```yaml
budget:
  reads:        { Public: 1000, Internal: 300, Confidential: 60, Restricted: 25 }      # records read per run
  egress_bytes: { Public: 1000000, Internal: 200000, Confidential: 20000, Restricted: 8000 }
  agent_window: { seconds: 3600, egress_bytes: { Confidential: 60000, Restricted: 20000 } }
```

`reads` caps how many records a run may read from resources of each class (a list output counts each item).
`egress_bytes` caps the content a run may send out, chosen by the highest class the run has read: a run that has
read a Restricted record gets the Restricted allowance. `agent_window` applies the same idea to one agent across
all its runs over a sliding window, so a drip spread over many small runs adds up. Over any budget the call needs
a human (`budget.reads.<class>`, `budget.egress.<class>`, `budget.agent_window.<class>`).

## Attack chains

```yaml
chains:
  - id: chain.restricted_read_then_egress
    steps:
      - { action: read, min_class: Restricted }
      - { action: egress }
    score: { internal: 0.3, external: 0.6 }
    reason: this run read Restricted data and is now sending data out
```

A chain is an ordered list of steps (each may name `tool`, `action` and `min_class`). When the current call matches
the last step and the earlier steps happened in that order earlier in the same run, the chain's score is added as a
signal: `internal` or `external` by the call's destination. Each call may look fine alone; the sequence is what
raises the risk. With the default scores, a Restricted read followed by an internal email is monitored, and followed
by an external send needs a human.

## Delegation

When one agent asks another to act (HR asks Finance to pay something), the orchestrator names the requester in
`X-Dwarpal-On-Behalf-Of` (`hr`, or a chain such as `hr,support`). The call is then checked against every agent in
the chain: the tool must be granted to all of them (a step-up tier of any applies), clearance is the lowest
`max_class`, ownership and `resource_acl` must hold for each, agent-scoped rules and sink rules of each apply, and
agent trust is the lowest in the chain. `tools/list` shows only the tools all of them hold. Naming a more privileged
agent adds nothing, so the header needs no credential; an agent missing from the catalogue is blocked
(`delegation.unknown`). Records carry `on_behalf_of` and a `delegation.<requester>><caller>` id.

## Previewing a policy change

```bash
dwarpal policy preview candidate.yaml --log audit/audit.jsonl --last 500
```

Before a new policy goes live, the preview replays the last N recorded decisions under it. For each record it keeps
what the detectors observed in that run and re-derives the policy-dependent part (thresholds, weights, lease, tool
tiers and clearance for every agent in a delegation chain, resource ACLs, rules) twice: under the policy in force
and under the candidate. It lists every decision that would change, with the factors added and removed, and counts
how many become stricter or looser. A fidelity line says how many recorded decisions the current policy's
re-derivation reproduces. Budgets, chains, sink rules and egress volume are kept as recorded, because they depend
on run state the log does not hold in full. `--fail-on-change` makes it usable as a CI gate; `--json` gives the full
report. It uses the same deterministic engine as `dwarpal verify --replay` and never writes to the log.
