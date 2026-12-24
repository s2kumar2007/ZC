# Roadmap

Done on the `product` branch

- [x] Several MCP servers, over stdio and HTTP; `dwarpal init` for a starter policy
- [x] Watch mode, and `dwarpal suggest` to build a policy from real use
- [x] Approve or deny in the dashboard, personal sign-in, Slack alerts
- [x] Runs, sealed values and tool pins survive a restart (SQLite, encrypted)
- [x] OAuth sign-in, so AI apps connect with only the address
- [x] Hashed, expiring, revocable tokens for agents and approvers

Before the first paying customer

- [ ] Pilot with 3 teams on low-risk agents; measure false blocks, added delay and whether they keep it on
- [ ] Outside security review
- [ ] Audit log rotation and a retention setting
- [ ] Container image
- [ ] Try the Claude and ChatGPT apps against a public HTTPS deployment

When a customer needs it

- [ ] Approve from Slack itself
- [ ] SSO (OIDC) and approver roles
- [ ] Postgres and more than one broker
- [ ] Hosted multi-tenant version
