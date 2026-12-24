# Roadmap

- [x] Several MCP servers, over stdio and HTTP; `dwarpal init` for a starter policy
- [ ] **Watch mode:** log what would be blocked without blocking it, and suggest a policy from real use
- [ ] **Approvals:** approve or deny in the dashboard and in Slack
- [ ] **Saved state:** runs, sealed values and tool pins survive a restart (SQLite, then Postgres)
- [ ] **Identity:** hashed, expiring agent tokens, then OAuth / OIDC
- [ ] Pilot with 3 teams on low-risk agents; measure false blocks, added delay and whether they keep it on
- [ ] Only if pilots stay: SSO, multi-tenant cloud, outside security audit
