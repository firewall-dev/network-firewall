# KIRA Network Firewall

KIRA is a local dashboard for network rules, household device records, and optional AdGuard Home integration. The dashboard and Python API bind to `127.0.0.1`. A separate Linux gateway component can route traffic for clients connected behind it; it does not change router settings.

## Run locally on Windows

1. Install Python 3 and Node.js.
2. Open this directory in PowerShell and install packages with `npm install`.
3. Start the API in one terminal: `py server.py`.
4. Start the frontend in another: `npm run dev`.
5. Open the Vite address printed in the second terminal, usually `http://127.0.0.1:5173/`.

The Vite server forwards API requests to `127.0.0.1:8765`. For a production frontend, run `npm run build`; `py server.py` then serves the built site at `http://127.0.0.1:8765/`.

## What is in the dashboard

- **Network rules:** save domain and IP rules with optional day and time schedules. The Linux gateway syncs IPv4 destination rules from SQLite; AdGuard Home handles domain rules.
- **Device inventory:** keep device names, types, IP/MAC identifiers, notes, and household profiles in SQLite. KIRA does not scan Wi-Fi or read the Ooredoo router's leases. The Linux gateway can reserve addresses for devices with an IP and MAC recorded inside its LAN subnet.
- **Gateway DHCP leases:** when the dashboard shares a host with the Linux gateway, the Devices page lists current unexpired DHCP leases and matches them with inventory records by MAC or IP. Sleeping devices may remain listed until the lease expires; this is not an active reachability probe.
- **DNS policy profiles:** set parental filtering, Safe Search, safe browsing, and service blocking for each household profile. The service picker reads AdGuard Home's available service catalog; choosing services overrides its global blocked-service setting for that client. An empty selection inherits the global setting. Changes are saved locally until you manually sync profiles. For clients behind the Linux gateway, record both a LAN IP and MAC address to keep their DHCP address stable for per-device DNS policies.
- **AdGuard Home rule sync:** sync domain rules while preserving user rules outside KIRA's managed marker section. Scheduled rules are evaluated using the server's local time when automatic sync is enabled. IP rules are not DNS rules and are not sent.
- **Monitoring:** read AdGuard Home query totals, top clients/domains, and the latest 100 DNS log entries. The page refreshes every 30 seconds and never changes AdGuard settings. Query logging and statistics must be enabled in AdGuard Home for those sections to have data.
- **Backups:** download or restore rules, device records, and profile settings as JSON. Older rules-only and v3 backups are accepted. AdGuard client links are kept locally and are not included in backups.

## Linux gateway

`deploy/gateway/` contains a Linux IPv4 router for a dedicated computer with two network interfaces. It assigns an address to the downstream LAN interface, serves DHCP with dnsmasq, enables IPv4 forwarding, applies a default-deny nftables forward policy, and masquerades the LAN subnet out through the WAN interface. Return connections pass through conntrack. It manages only the `inet kira` and `ip kira_nat` nftables tables and never flushes the host's full ruleset. Active IPv4 allow and block rules are loaded from KIRA's SQLite database; a systemd timer refreshes schedule state once a minute. Allow rules take precedence over block rules for matching destination networks. The rules apply to clients behind the gateway.

On Debian or Ubuntu, identify the two network devices with `ip -br link` and check the host's WAN route with `ip -4 route`. Set up the WAN in the host's network manager so it gets an address and default route from the Ooredoo router. Install the gateway prerequisites and place the project at `/opt/kira`:

```sh
sudo apt update
sudo apt install dnsmasq nftables iproute2 procps
sudo install -d -m 0750 /etc/kira
sudo cp /opt/kira/deploy/gateway/gateway.example.json /etc/kira/gateway.json
sudo cp /opt/kira/deploy/gateway/kira-gateway.service /etc/systemd/system/
sudo cp /opt/kira/deploy/gateway/kira-dhcp.service /etc/systemd/system/
sudo cp /opt/kira/deploy/gateway/kira-policy-sync.service /etc/systemd/system/
sudo cp /opt/kira/deploy/gateway/kira-policy-sync.timer /etc/systemd/system/
```

Edit `/etc/kira/gateway.json` for the actual interface names, LAN subnet/address, DHCP lease range, DNS addresses, `database_path`, and (optionally) `traffic_database_path`. Set `database_path` to the same SQLite file used by the KIRA dashboard. Traffic history is stored separately at `/var/lib/kira/gateway-traffic.sqlite3` by default; the dashboard reads this file without write access. The WAN interface must already have upstream connectivity and the host's IPv4 default route must use it. Keep the LAN interface out of any other DHCP service. Then preview the generated config and start KIRA:

```sh
sudo python3 /opt/kira/deploy/gateway/kira-gateway.py plan --config /etc/kira/gateway.json
sudo systemctl daemon-reload
sudo systemctl enable --now kira-gateway.service
sudo systemctl status kira-gateway.service kira-dhcp.service
sudo python3 /opt/kira/deploy/gateway/kira-gateway.py status --config /etc/kira/gateway.json
```

The plan shows the nftables and DHCP settings. Starting the service sets the LAN address, checks dnsmasq's config, applies KIRA's firewall tables, enables forwarding, and starts DHCP. The policy timer then syncs active IP allow and block rules from the shared database every minute, using the host's local time for schedules. It also refreshes DHCP reservations when an inventory device has both a MAC address and a fixed IP inside the configured LAN subnet. The status command reports the WAN default route, forwarding state, KIRA tables, active IP rule counts, and systemd service state. When the dashboard runs on this host, it reads the gateway status and lists current DHCP leases. Live nftables counters reset when the gateway restarts; a separate traffic history records counter deltas in five-minute buckets and retains the last 30 days. The Devices page plots per-device upload and download usage for 24 hours (five-minute buckets), 7 days, or 30 days (hourly totals), including usage across gateway restarts. History collection runs with the policy sync timer, so it starts after that timer is enabled and running. Clients receive the KIRA LAN address as their default gateway and the configured DNS servers. To use AdGuard Home on this Linux gateway, it must listen on the LAN address at port 53; set that address in `dns_servers`. Otherwise the example uses public DNS resolvers. Domain rules and profile-level DNS settings still require AdGuard Home and are not nftables rules.

Use a dedicated gateway computer and verify interface names and upstream access before enabling it. The KIRA input chain uses a default-drop policy for traffic addressed to the host, while allowing LAN clients to reach host services. `sudo systemctl disable --now kira-gateway.service` stops DHCP and policy sync, removes KIRA's firewall tables and LAN address, and disables IPv4 forwarding. Run `sudo systemctl restart kira-dhcp.service` after changing the DHCP or DNS settings in the config file. Run `sudo systemctl restart kira-gateway.service` after changing gateway interfaces or the LAN subnet.

## OPNsense backend

The same agent script can enforce KIRA IPv4 allow/block rules through OPNsense's REST API instead of hosting routing, DHCP, and nftables itself. OPNsense keeps ownership of routing, NAT, and DHCP; KIRA only manages firewall aliases and filter rules that it created. Select the backend with `"backend": "opnsense"` in the config file (existing configs without `backend` remain on `nftables`). See `deploy/gateway/opnsense.example.json`.

KIRA's policy input is behind a `PolicySource` interface (`deploy/gateway/policy.py`). New implementations read a JSON file or an HTTP(S) JSON endpoint such as the Spring Boot API, and never read the dashboard SQLite database or import `server.py`. The payload is `{"rules": [...], "devices": [...]}`; each rule has `rule_type`, `target`, `action`, and optional `schedule_enabled`, `schedule_days`, `start_time`, and `end_time`. Schedules are evaluated by the agent using the agent host's local time. Legacy nftables installs without `policy_source` still use the old SQLite read adapter for compatibility.

OPNsense-specific settings live under `opnsense`:

- `url`: OPNsense base URL. HTTPS is required for remote hosts; plain HTTP is accepted only for localhost.
- `api_key`, `api_secret`: credentials or references via `api_key_env` / `api_secret_env` or `api_key_file` / `api_secret_file`. If omitted, `KIRA_OPNSENSE_API_KEY` and `KIRA_OPNSENSE_API_SECRET` are read from the agent's environment. Credentials stay on the agent host and are not written to status or plan output.
- `interface` and `source_network`: the OPNsense interface and IPv4 client network the KIRA rules apply to. `sequence` optionally positions the KIRA rules before broader allow rules (block first, then pass).
- `verify_tls` defaults to `true`; use `ca_file` for a private CA or explicitly set `verify_tls` to `false` only for a self-signed lab firewall.
- `state_path` defaults to `/var/lib/kira/opnsense-state.json`.

The policy source can use a bearer token from the agent host (`bearer_token`, `bearer_token_env`, or `bearer_token_file`). Example:

```json
{
  "backend": "opnsense",
  "opnsense": {
    "url": "https://192.168.50.1",
    "api_key_env": "KIRA_OPNSENSE_API_KEY",
    "api_secret_env": "KIRA_OPNSENSE_API_SECRET",
    "interface": "lan",
    "source_network": "192.168.50.0/24",
    "sequence": 1,
    "state_path": "/var/lib/kira/opnsense-state.json"
  },
  "policy_source": {
    "type": "http",
    "url": "http://127.0.0.1:8080/api/gateway/policy",
    "bearer_token_env": "KIRA_POLICY_TOKEN"
  }
}
```

KIRA creates two aliases (`KIRA_ALLOW_V4`, `KIRA_BLOCK_V4`) and two filter rules marked with a random owner ID, and records their UUIDs in the agent-local state file. It only updates or deletes UUIDs from that state file and refuses to adopt or overwrite an existing OPNsense object with a colliding alias name. Keep the state file: if it is lost while KIRA objects still exist, the agent fails safely with an ownership conflict instead of touching them. `plan` prints the desired objects without contacting OPNsense or printing credentials; `sync` refreshes aliases/rules from the active policy snapshot; `status` checks the tracked objects; `stop` removes only KIRA-owned rules and aliases.

The OPNsense backend is available with the same commands, for example:

```sh
sudo python3 /opt/kira/deploy/gateway/kira-gateway.py plan --config /etc/kira/gateway.json
sudo python3 /opt/kira/deploy/gateway/kira-gateway.py apply --config /etc/kira/gateway.json
sudo python3 /opt/kira/deploy/gateway/kira-gateway.py sync --config /etc/kira/gateway.json
```

For a systemd install on the agent host, `deploy/gateway/kira-opnsense.service`, `kira-opnsense-sync.service`, and `kira-opnsense-sync.timer` mirror the Linux gateway units without starting dnsmasq or requiring nftables on the agent host.

For the Ooredoo topology, connect a LAN port on the router to KIRA's WAN interface. Connect KIRA's LAN interface to a switch or a separate access point configured as a bridge with its own DHCP server disabled. Clients on that downstream network receive KIRA as their gateway. Devices connected directly to the Ooredoo Wi-Fi bypass KIRA; they would need to move to the downstream access point, which requires access to the router or another Wi-Fi access point. This gateway is IPv4 only and does not assume WireGuard support.

## Agent control plane

Each gateway agent can register with the KIRA control plane (the `server.py` API) so the dashboard can track which agent owns which capability. The control plane is optional: the agent keeps working with no control plane configured, writes its local status file as before, and only logs a warning if the control plane is unreachable.

### Control plane API (all protected by `KIRA_AGENT_TOKEN`)

- `POST /api/agents/register` — an agent sends `id`, `backend_type`, and `capabilities`. The id persists in `/var/lib/kira/agent-id` on the agent host.
- `POST /api/agents/<id>/status` — heartbeat plus a status payload; refreshes `last_seen`.
- `GET /api/agents` — lists agents with id, backend, capabilities, and last-seen time.
- `GET /api/agents/ownership` — resolves, for each capability, which single agent owns it.

Set `KIRA_AGENT_TOKEN` on the server and send `Authorization: Bearer <token>` on each request.

### Capability model and conflicts

Each backend declares its capabilities:

- Linux/nftables: `enforce_ip_rules`, `dhcp_reservations`, `traffic_counters`, `routing_nat`
- OPNsense: `enforce_ip_rules`

LAN-scoped capabilities (`routing_nat`, `dhcp_reservations`) include a LAN qualifier such as `routing_nat:192.168.50.0/24`. If two agents claim the same LAN-scoped capability, the control plane marks it as a conflict and the dashboard shows a warning banner. Non-scoped capabilities (`enforce_ip_rules`, `traffic_counters`) have a single owner.

### Agent config: `control_plane`

Add an optional `control_plane` section to `gateway.json`:

```json
{
  "backend": "nftables",
  "wan_interface": "enp1s0",
  "lan_interface": "enp2s0",
  "lan_cidr": "192.168.50.0/24",
  "lan_address": "192.168.50.1",
  "dhcp_start": "192.168.50.100",
  "dhcp_end": "192.168.50.200",
  "dns_servers": ["1.1.1.1", "9.9.9.9"],
  "database_path": "/opt/kira/kira.sqlite3",
  "control_plane": {
    "url": "http://127.0.0.1:8765",
    "token_env": "KIRA_CONTROL_PLANE_TOKEN"
  }
}
```

`url` is the control-plane base URL. `token` supports inline `token`, `token_env` (environment variable), or `token_file` (absolute path), mirroring the existing OPNsense credential handling. If omitted, `KIRA_CONTROL_PLANE_TOKEN` is read from the environment. Credentials stay on the agent host and are never written to logs or status output.

On start the agent registers its id, backend, and capabilities; after each `apply`/`sync` it pushes its collected status to `/api/agents/<id>/status`. The local status file (`/run/kira/gateway-status.json` by default) is still written regardless.

### Topology example: OPNsense agent plus Linux agent

Run a dedicated Linux gateway for routing/NAT/DHCP and a separate OPNsense agent for IPv4 firewall rules:

| Agent | Host | Capabilities | Control plane role |
|-------|------|--------------|-------------------|
| `linux-gw` | Linux gateway host (WAN+LAN) | `enforce_ip_rules:192.168.50.0/24`, `dhcp_reservations:192.168.50.0/24`, `routing_nat:192.168.50.0/24`, `traffic_counters` | Owns NAT and DHCP on the LAN |
| `opnsense-gw` | OPNsense host | `enforce_ip_rules` | Owns IP allow/block firewall rules only |

Both agents register with the same control plane URL. Since `routing_nat` and `dhcp_reservations` are LAN-scoped and only `linux-gw` claims them for `192.168.50.0/24`, there is no conflict. If a second agent were added with `routing_nat:192.168.50.0/24`, the dashboard would flag a conflict until one agent relinquishes it.

## AdGuard Home connection

Set these variables in the environment used to start the Python server:

- `KIRA_ADGUARD_URL`
- `KIRA_ADGUARD_USERNAME`
- `KIRA_ADGUARD_PASSWORD`

Use HTTPS for a remote AdGuard Home URL. Plain HTTP is accepted only for `localhost`, `127.0.0.1`, or `::1`. Credentials stay in the server process and must not be placed in frontend code or committed to Git.

Adding these variables enables the manual sync buttons. Automatic scheduled domain-rule sync is a separate option: set `KIRA_ADGUARD_AUTO_SYNC=1`. While enabled, the server checks once a minute and writes only when the KIRA-managed rules change. Profile sync remains manual. KIRA does not configure clients to use AdGuard Home; DNS requests must already reach that server.

Profile sync creates AdGuard clients with KIRA-managed names and records their names locally. It updates only clients linked to those local records. If an identifier matches an unlinked AdGuard client, KIRA reports a conflict and leaves that client alone. Removing a device from the local inventory does not delete its AdGuard client.

The integration uses AdGuard Home's documented [filtering and client APIs](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml), including its blocked-service catalog. No live AdGuard Home server is required to run the local tests.

## Data and checks

The default SQLite file is `kira.sqlite3` beside `server.py`. Set `KIRA_DB_PATH` to use another location. Backups include device records, profile protections, and per-profile service selections in `kira-config-v5`; earlier backup formats remain supported. Existing databases gain the service selection field automatically.

Run backend tests with:

```powershell
py -m unittest discover -s tests -v
```

Build the React and TypeScript frontend with:

```powershell
npm run build
```

GitHub Actions runs these checks for pushes and pull requests.

## AI pull request review

`.github/workflows/ai-review.yml` runs a LangChain review agent on every non-draft pull request before merge. It reads the pull request diff, surrounding code, and tests with read-only git tools, then posts a GitHub review as feedback with inline comments on changed lines and any additional findings in the review body. When the verdict is `REQUEST_CHANGES` (or a critical/high finding is present), the check exits non-zero so branch protection can block merging.

The workflow runs reviewer code from the base branch and treats the pull request checkout as read-only data. Until this workflow first lands on the base branch, it bootstraps itself from the pull request copy.

### Enable it

1. Add repository secrets in *Settings → Secrets and variables → Actions*:
   - `AI_REVIEW_API_KEY`: API key for the model provider (OpenAI by default).
   - `REVIEW_OWNER_TOKEN` (optional): fine-grained personal access token for the repository owner with *Pull requests: Read and write* and *Issues: Read and write*. When set, reviews and comments are posted as the owner account. If omitted, the workflow falls back to `GITHUB_TOKEN` (`github-actions[bot]`) with the workflow's `pull-requests: write` and `issues: write` permissions.
2. Optional repository variables:
   - `AI_REVIEW_MODEL`: LangChain model string, default `openai:gpt-4o-mini`. For example `openai:gpt-4o`, or `anthropic:claude-sonnet-4-5` after adding `langchain-anthropic` to `requirements-review.txt`. Use `openai:<model>` with `AI_REVIEW_BASE_URL` for OpenAI-compatible endpoints.
   - `AI_REVIEW_BASE_URL`: base URL for an OpenAI-compatible API.
   - `AI_REVIEW_AUTO_APPROVE`: set to `true` to submit an `APPROVE` review when no blocking issues are found. By default clean reviews are posted as `COMMENT`.
   - `AI_REVIEW_BLOCKING`: set to `false` to post findings without failing the check (default `true`).
3. Optional: require the `AI code review` status check in branch protection for `main` so the check must pass before merging.

If `AI_REVIEW_API_KEY` is not configured (including for fork pull requests, where repository secrets are unavailable), the workflow logs a skip notice and exits successfully instead of failing the pull request. Findings are AI-generated; verify them before applying changes.

### Run locally

```powershell
py -m venv .venv
.venv\Scripts\pip install -r requirements-review.txt
git fetch origin main
$env:OPENAI_API_KEY = "sk-..."
.venv\Scripts\py -m review_agent --base origin/main --head HEAD --dry-run
```

`--dry-run` prints the review body and inline comments without contacting GitHub. Without `--dry-run`, set `GITHUB_TOKEN`, `GITHUB_REPOSITORY`, and `PR_NUMBER` to post through the GitHub API. The reviewer implementation lives in `review_agent/`; its pure tests run with the backend suite, and the LangChain integration tests run in the `Review agent tests` CI job after installing `requirements-review.txt`.

## Deployment

The manual GitHub Actions deployment workflow expects an existing Debian host and a `production` environment with its SSH secrets configured. It does not create a server. The dashboard remains bound to loopback on that host; connect through an SSH tunnel. Review `deploy/` and `.github/workflows/deploy.yml` before setting up deployment.

## Not implemented

KIRA does not configure the Ooredoo ZLT X25 Pro, discover Wi-Fi clients, provide a WireGuard tunnel, or automatically redirect the existing home network through its gateway component. Domain rules and profile DNS settings need AdGuard Home and only affect requests that reach that resolver. IP rules are applied to forwarded IPv4 traffic when the Linux gateway and its policy timer are installed and point to the dashboard's database. The gateway does not yet enforce per-device profile firewall policies.
