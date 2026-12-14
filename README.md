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

## Current limits

Schedules are stored in local time as configuration; they are not currently evaluated or enforced. No router integration, cloud deployment, DNS resolver, nftables rules, or WireGuard tunnel is configured. No traffic is being filtered. Keep this development server local; do not port-forward it or expose it publicly.
