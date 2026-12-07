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
