# Put Dwarpal in front of your own MCP servers

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/). Early software: start with low-risk servers.

## 1. List your servers

Use the `mcpServers` format your MCP client already has (JSON or YAML). Name secrets as `${VARIABLES}`; they are read
from the environment when the broker starts.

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

## 2. Create the configuration

```bash
git clone -b product https://github.com/s2kumar2007/ZC dwarpal && cd dwarpal && uv sync
uv run dwarpal init my-dwarpal --from mcp.json --domain yourcompany.com
```

`init` connects to every server and prints each tool with its guessed action. Reads are allowed; writes, and anything
that can send data out, need approval. **Review the guesses** in `catalog/tools.yaml`: they come from tool names.
The directory holds credentials, so it is readable only by you and ignored by git.

## 3. Run it and connect your agent

```bash
uv run dwarpal serve --home my-dwarpal
```

Point the MCP client at `http://127.0.0.1:8200/mcp` with two headers:

```
Authorization: Bearer <dev_token from my-dwarpal/catalog/agents.yaml>
X-Sentinel-Agent: assistant
```

Dashboard: <http://127.0.0.1:8200/dashboard>. Check the audit log with
`uv run dwarpal verify my-dwarpal/audit/audit.jsonl --replay`.

Remove the servers from the client's own configuration, or the agent can still reach them directly.

## Current limits

- **Approvals:** there is no approval screen yet, so a tool under `step_up` in `policy.yaml` is refused. Move it to
  `allow` once you trust it, or set `SENTINEL_APPROVER_URL` to your own approver service.
- **Text only:** images and other content the broker cannot inspect are withheld, with a note to the agent.
- **Runs:** exposure and send limits are tracked per run. Clients that use MCP sessions get one run per session. Newer
  clients have no session, so they share one run until the broker restarts and get stricter over time. Send a
  different `X-Sentinel-Run` header per task to separate them.
- **State is in memory:** a restart forgets sealed values and run history, and pins tool definitions afresh.
- **Identity** is a fixed token per agent. Keep the broker on localhost until that changes.
- Tools only: MCP resources and prompts are not forwarded. OAuth sign-in and the old SSE transport are not supported.
