# KIRA dashboard (React + TypeScript)

Local MVP: React/TypeScript + Vite frontend, Python standard-library API, and SQLite storage for domain/IP rules with optional day/time schedules. It binds to loopback only. It does not yet enforce DNS, firewall, or VPN rules.

## Windows 10 development run

1. Install Node.js and Python 3.
2. In PowerShell, open this folder and install the frontend packages once: `npm install`.
3. Start the local API in one terminal: `py server.py`.
4. Start the React app in a second terminal: `npm run dev`.
5. Open the exact Vite URL printed in the second terminal, normally `http://127.0.0.1:5173/`.
6. Stop both with Ctrl+C.

The frontend proxies API requests to `127.0.0.1:8765`. Both processes must be running. The production build can be generated with `npm run build`; then `py server.py` serves it at `http://127.0.0.1:8765/`.

The SQLite database is `kira.sqlite3`. Export and restore JSON backups in the dashboard. Existing v0.1 domain rules are migrated to the current schema when the API starts.

## Device inventory

The **Devices** section stores manually entered device name, type, optional IP/MAC identifiers, notes, and a free-form household profile. IP and MAC values are validated and unique when provided. Device records are included in `kira-config-v3` JSON backups; older rules-only backups are still accepted and restore with an empty device inventory. This is a local inventory only: it does not scan the LAN, integrate with router leases, or apply profile-specific policies.

## Tests and CI

Run the backend unit tests with `py -m unittest discover -s tests -v`. GitHub Actions runs these tests and a clean React/TypeScript production build on pushes and pull requests.

## AdGuard filter export

Use **AdGuard filter** in the dashboard to download an AdGuard-compatible domain list. It includes unscheduled domain block and exception rules, using AdGuard's `||domain^` and `@@` syntax ([AdGuard filtering syntax](https://adguard.com/kb/general/ad-filtering/create-own-filters/)). Static exports omit IP rules and scheduled rules. This is a download only; importing or hosting the list is a separate step and no traffic is filtered by the export itself.

## Optional AdGuard Home sync

The dashboard can sync always-active domain rules to an existing AdGuard Home instance. Set `KIRA_ADGUARD_URL`, `KIRA_ADGUARD_USERNAME`, and `KIRA_ADGUARD_PASSWORD` in the environment of the Python server. Remote URLs must use HTTPS; plain HTTP is accepted only for localhost. Keep these credentials out of frontend files and source control. The sync button stays disabled until all three values pass validation.

Sync reads `/control/filtering/status`, replaces only the section between KIRA's managed markers in `user_rules`, and submits the merged list to `/control/filtering/set_rules`. Existing rules outside that section are kept. If the markers are malformed or the API response is invalid, sync stops without writing. The manual sync button requires confirmation and includes scheduled domain rules that are active at sync time. IP rules are excluded. The downloadable static filter remains a snapshot of unscheduled domain rules. The AdGuard Home API requires Basic Auth and accepts JSON rule lists ([OpenAPI](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml), [API changelog](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/CHANGELOG.md)).

To also enforce scheduled domain rules, set `KIRA_ADGUARD_AUTO_SYNC=1` in the Python server environment. This is a separate opt-in setting: credentials alone do not enable automatic writes. While enabled and the dashboard server is running, it checks once per minute, evaluates schedules using the server's local timezone, and updates AdGuard only when the KIRA-managed rule list changes. Overnight windows belong to the day selected as their start day (for example, Monday 21:00–07:00 remains active until Tuesday 07:00). Keep the server running for automatic updates to occur; there is no catch-up while it is stopped.

## Manual deployment workflow

`.github/workflows/deploy.yml` only deploys when manually dispatched from `main` with its confirmation input checked. It requires a GitHub Actions environment named `production` and these environment secrets:

- `KIRA_SSH_HOST`, `KIRA_SSH_USER`, `KIRA_SSH_PORT`
- `KIRA_SSH_PRIVATE_KEY`: a deploy-only SSH private key
- `KIRA_SSH_KNOWN_HOSTS`: a host key line verified independently before saving

The deployment workflow does not create a cloud VM. It expects an existing Debian host with Python 3, OpenSSH, `systemd --user`, and user lingering enabled. On that host, the dashboard binds only to `127.0.0.1:8765`; use an SSH tunnel to access it. The release script keeps prior releases and switches back if restart or its loopback health check fails. Add a required reviewer to the `production` environment before storing deployment secrets.

## Current limits

Schedules are evaluated for AdGuard Home only when `KIRA_ADGUARD_AUTO_SYNC=1` and KIRA is running. AdGuard sync requires an existing, reachable AdGuard Home installation and is not configured by default. Sync updates DNS filtering rules at AdGuard Home, but does not direct any clients to that resolver. Device profiles are inventory labels only. No router integration, cloud server, nftables rules, or WireGuard tunnel is configured, and no traffic is routed through KIRA. Keep this development server local; do not port-forward it or expose it publicly.
