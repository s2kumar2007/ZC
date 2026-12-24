# Put Dwarpal in front of your own MCP servers

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/) on Linux, macOS or WSL2. Pilot-stage software: it has not had
an outside security audit, so start with low-risk servers.

## 1. Install

```bash
uv tool install git+https://github.com/s2kumar2007/ZC@product
```

## 2. List your servers

Use the `mcpServers` format your MCP client already has (JSON or YAML), saved as `mcp.json`. Name secrets as
`${VARIABLES}`; they are read from the environment when the broker starts.

```json
{
  "mcpServers": {
    "files":  { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/shared"] },
    "remote": { "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer ${REMOTE_TOKEN}" } }
  }
}
```

- Server names use lower-case letters, digits and `-`. Agents see each tool as `<server>__<tool>`.
- Child processes do **not** inherit the broker's environment. List what one needs under its `env`.
- `command` runs as your user, so only list servers you trust to run.

## 3. Create the configuration

```bash
dwarpal init my-dwarpal --from mcp.json --domain yourcompany.com --watch
```

`init` connects to every server and prints each tool with its guessed action. Reads are allowed; writes, and anything
that can send data out, need approval. **Review the guesses** in `catalog/tools.yaml`: they come from tool names.

It shows two tokens **once**: the agent's, and yours for the dashboard. Never give yours to an agent, or it could
approve its own calls.

## 4. Run it and connect your agent

```bash
dwarpal serve --home my-dwarpal
```

Sign in at <http://127.0.0.1:8200/dashboard>, then add `http://127.0.0.1:8200/mcp` to your AI app
([next section](#connect-an-ai-app)). **Remove the servers from the client's own configuration**, or the agent can still
reach them directly.

### Connect an AI app

**With OAuth (only the address).** The app opens a Dwarpal page. Sign in there with your approver token, choose which
agent the app acts as, and press Allow. For example, in Claude Code:

```bash
claude mcp add --transport http dwarpal http://127.0.0.1:8200/mcp     # then run /mcp in Claude Code to sign in
```

**With the agent's token**, for scripts and apps without OAuth, send `Authorization: Bearer <agent token>`.

**Web and phone apps**, such as Claude and ChatGPT, connect from their own cloud, so they need a public HTTPS address.
For a ready-made server setup, see [deploy.md](deploy.md). By hand: put a reverse proxy in front, set `DWARPAL_PUBLIC_URL=https://dwarpal.yourcompany.com`, and add
`https://dwarpal.yourcompany.com/mcp` as a custom connector. The dashboard is then public too, protected by sign-in;
limit `/dashboard` to your own network in the proxy if you can, but leave `/oauth/connect` reachable for people
connecting an app.

A connection lasts 90 days. End it sooner under **Connected apps** in the dashboard. It also ends when its agent or
the approver who allowed it is revoked.

## 5. From watching to protecting

`--watch` records what Dwarpal would stop but blocks, hides and cleans nothing. Only callers without a valid token are
refused. After a few days of normal use:

```bash
dwarpal suggest --home my-dwarpal --write suggested.yaml   # a policy based on what agents really did
```

Check the suggestions, preview them with the command it prints, then replace `policy.yaml` and set `mode: enforce`.
The running broker picks it up.

## Approvals

A call that needs approval appears in the dashboard with its exact arguments. **Approve once** covers that one call.
The agent waits 45 seconds; if you decide later, it can repeat the same call within 15 minutes of your approval.
A tool whose definition changes is blocked until you accept the new version there.

For a message in Slack when someone is needed, set `DWARPAL_ALERT_WEBHOOK` to an incoming webhook. It names the agent
and tool, never the arguments, and links to the dashboard. You decide in the dashboard, not in Slack.

## People and agents

```bash
dwarpal agent    add billing-bot --home my-dwarpal    # also: rotate, revoke, list
dwarpal approver add priya       --home my-dwarpal
```

Tokens expire after 90 days (`--days`). Changes apply to a running broker at once, including open dashboard sessions.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_HOST`, `SENTINEL_BROKER_PORT` | `127.0.0.1`, `8200` | Where it listens |
| `DWARPAL_HOME` | | Instead of `--home` |
| `DWARPAL_PUBLIC_URL` | `http://127.0.0.1:8200` | The address people use. Required behind a reverse proxy. `https://`, except on localhost |
| `DWARPAL_APPROVAL_WAIT`, `DWARPAL_APPROVAL_KEEP` | `45`, `900` | Seconds a call waits; seconds a request or approval lasts |
| `DWARPAL_ALERT_WEBHOOK` | | Slack-compatible incoming webhook |
| `DWARPAL_METRICS_TOKEN` | | Turns on Prometheus `/metrics` for this bearer token |

To let others reach it, keep it on `127.0.0.1` behind a reverse proxy that adds HTTPS, and set `DWARPAL_PUBLIC_URL`.

## Back up and check

The whole installation is the `my-dwarpal` directory. Stop the broker, then copy it. It holds credentials: keep the copy
private, and `state.key` apart from `state.db` if you can. Check the audit log at any time with
`dwarpal verify my-dwarpal/audit/audit.jsonl --replay`.

## Current limits

- **One broker per directory.** No high availability yet.
- **Text only:** images and other content the broker cannot inspect are withheld, with a note to the agent.
- **Runs:** exposure and send limits are tracked per run, for up to 24 idle hours. Clients that use MCP sessions get
  one run per session. Newer clients have no session, so each connected app (or agent token) is one run that gets
  stricter over time, and one call waiting for approval holds up that agent's others. Send a different `X-Sentinel-Run` header per task to
  separate them.
- **The audit log grows without rotation**, and holds call arguments (cards, secrets and government ids masked).
- **Approvers are equal:** there are no roles, and no company SSO.
- Tools only: MCP resources and prompts are not forwarded. The old SSE transport is not supported.
