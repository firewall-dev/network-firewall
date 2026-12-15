# KIRA Network Firewall

KIRA is a local dashboard for network rules, household device records, and optional AdGuard Home integration. The dashboard and Python API bind to `127.0.0.1`; they do not change router settings or route traffic.

## Run locally on Windows

1. Install Python 3 and Node.js.
2. Open this directory in PowerShell and install packages with `npm install`.
3. Start the API in one terminal: `py server.py`.
4. Start the frontend in another: `npm run dev`.
5. Open the Vite address printed in the second terminal, usually `http://127.0.0.1:5173/`.

The Vite server forwards API requests to `127.0.0.1:8765`. For a production frontend, run `npm run build`; `py server.py` then serves the built site at `http://127.0.0.1:8765/`.

## What is in the dashboard

- **Network rules:** save domain and IP rules with optional day and time schedules. These are local configuration until synced to a supported service.
- **Device inventory:** keep device names, types, IP/MAC identifiers, notes, and household profiles in SQLite. KIRA does not scan the Wi-Fi network or read router leases.
- **DNS policy profiles:** set parental filtering, Safe Search, safe browsing, and service blocking for each household profile. The service picker reads AdGuard Home's available service catalog; choosing services overrides its global blocked-service setting for that client. An empty selection inherits the global setting. Changes are saved locally until you manually sync profiles. A device needs a usable IP or MAC identifier.
- **AdGuard Home rule sync:** sync domain rules while preserving user rules outside KIRA's managed marker section. Scheduled rules are evaluated using the server's local time when automatic sync is enabled. IP rules are not DNS rules and are not sent.
- **Monitoring:** read AdGuard Home query totals, top clients/domains, and the latest 100 DNS log entries. The page refreshes every 30 seconds and never changes AdGuard settings. Query logging and statistics must be enabled in AdGuard Home for those sections to have data.
- **Backups:** download or restore rules, device records, and profile settings as JSON. Older rules-only and v3 backups are accepted. AdGuard client links are kept locally and are not included in backups.

## Linux gateway (early implementation)

KIRA now includes a Linux IPv4 forwarding and firewall component in `deploy/gateway/`. It uses a dedicated `inet kira` filter table and `ip kira_nat` masquerade table. It does not flush the host's complete nftables ruleset. Forwarding is default-deny; traffic from the configured LAN subnet can initiate connections out through the WAN interface, and return traffic is accepted through conntrack. The gateway currently handles IPv4 only.

The gateway is separate from the dashboard process and must be installed on a Linux computer with two network interfaces. Copy `deploy/gateway/gateway.example.json` to `/etc/kira/gateway.json`, set the actual WAN and LAN interface names and LAN subnet, then preview the rules before applying:

```sh
sudo install -d -m 0750 /etc/kira
sudo cp deploy/gateway/gateway.example.json /etc/kira/gateway.json
sudo python3 deploy/gateway/kira-gateway.py plan --config /etc/kira/gateway.json
sudo python3 deploy/gateway/kira-gateway.py apply --config /etc/kira/gateway.json
```

`apply` requires Linux, root, `nft`, and `sysctl`. It installs KIRA's firewall tables and enables IPv4 forwarding for the running system. Set up the host's WAN and LAN interface addresses, client DHCP, and DNS separately; this component does not configure those services or change router settings. To have the firewall applied at startup, review and install `deploy/gateway/kira-gateway.service` after placing the project at `/opt/kira`, then enable it with systemd. Use a dedicated gateway host and confirm interface names and local access before applying, because the KIRA input chain applies a default-drop policy to that host.

For the Ooredoo router topology, connect its LAN to KIRA's WAN, then connect a separate access point or switch to KIRA's LAN. Clients behind that LAN can use KIRA as their gateway once their IP configuration points to KIRA. Devices still connected directly to the Ooredoo Wi-Fi bypass KIRA; changing that requires control of the router or moving those clients to KIRA's downstream network. No WireGuard client support is assumed.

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

## Deployment

The manual GitHub Actions deployment workflow expects an existing Debian host and a `production` environment with its SSH secrets configured. It does not create a server. The dashboard remains bound to loopback on that host; connect through an SSH tunnel. Review `deploy/` and `.github/workflows/deploy.yml` before setting up deployment.

## Not implemented

KIRA does not configure the Ooredoo ZLT X25 Pro, discover Wi-Fi clients, provide a WireGuard tunnel, or automatically redirect the existing home network through its gateway component. Domain, IP, and schedule entries in the dashboard do not create kernel firewall rules. AdGuard integrations only affect DNS requests that already reach the configured AdGuard Home server. The Linux gateway component is an early manual setup and does not yet connect dashboard rules or device profiles to nftables.
