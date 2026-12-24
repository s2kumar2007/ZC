# Put Dwarpal on a server

For using it from web and phone AI apps, or with a team. You need a server and a domain name. This is for pilots: one
server, no failover, and no outside security audit yet, so connect low-risk tools first.

## 1. Server and domain

1. Create an **Ubuntu 24.04** server with at least 1 GB of memory (2 GB if your tool servers use Node.js).
2. In its firewall, allow ports **22, 80 and 443** only.
3. At your domain provider, add an **A record**, such as `dwarpal.yourdomain.com`, with the server's IP address.

## 2. Install

```bash
ssh root@SERVER_IP
apt update && apt install -y git
git clone -b product https://github.com/s2kumar2007/ZC dwarpal
sudo WITH_NODE=1 bash dwarpal/deploy/setup.sh dwarpal.yourdomain.com
```

Leave out `WITH_NODE=1` if none of your tool servers start with `npx`. The script installs Dwarpal as a service with
its own user, and Caddy, which gets the HTTPS certificate by itself.

## 3. Configure and start

Put your tool servers in `/etc/dwarpal/mcp.json` ([format](quickstart.md#2-list-your-servers)). Put any secrets it names
as `${NAME}` in `/etc/dwarpal/env`, one `NAME=value` per line. Then:

```bash
sudo dwarpal init /var/lib/dwarpal/home --from /etc/dwarpal/mcp.json --watch
sudo systemctl start dwarpal
```

`init` shows two tokens once: save both. Open `https://dwarpal.yourdomain.com/dashboard` and sign in with the second one.

Tool servers run as the `dwarpal` user. They cannot read `/home`, and can write only under `/var/lib/dwarpal`. To let
one write elsewhere, run `sudo systemctl edit dwarpal` and add `ReadWritePaths=/that/folder` under `[Service]`.

## 4. Connect an AI app

Add `https://dwarpal.yourdomain.com/mcp` as a custom connector, leaving any OAuth client fields empty. The app opens a
Dwarpal page: check the address it shows, sign in with your **approver** token, choose the agent and press Allow.

- **Claude:** Settings, Connectors, Add custom connector.
- **ChatGPT:** needs developer mode, and may allow only reading on some plans.

Menus change, so check the app's own help if you do not see these. Not yet confirmed against these two apps.

## Look after it

| Task | Command |
|---|---|
| Is it running? | `sudo systemctl status dwarpal` |
| Logs | `sudo journalctl -u dwarpal -n 50` |
| Update | `git -C dwarpal pull && sudo bash dwarpal/deploy/setup.sh dwarpal.yourdomain.com` |
| Add a person | `sudo dwarpal approver add priya --home /var/lib/dwarpal/home` |
| Suggest a policy | `sudo dwarpal suggest --home /var/lib/dwarpal/home` |
| Check the audit log | `sudo dwarpal verify /var/lib/dwarpal/home/audit/audit.jsonl --replay` |

**Back up** `/var/lib/dwarpal/home` and `/etc/dwarpal` with the service stopped. They hold credentials: keep the copy
private.

**Limit the dashboard** to your own address by editing `/etc/caddy/Caddyfile` (the lines are there, commented out), then
`sudo systemctl reload caddy`.

## If something is wrong

- **Browser says the site is not secure or cannot be reached:** the A record is missing or new, or ports 80 and 443 are
  closed. Run `sudo journalctl -u caddy -n 50`.
- **502 error:** Dwarpal is not running. Check its logs; a missing `${NAME}` is named there.
- **The app cannot connect:** open `https://dwarpal.yourdomain.com/.well-known/oauth-authorization-server`. It must show
  your domain. If not, correct `DWARPAL_PUBLIC_URL` in `/etc/dwarpal/env` and restart.
