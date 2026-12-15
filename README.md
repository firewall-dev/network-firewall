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

KIRA does not configure the Ooredoo ZLT X25 Pro, discover Wi-Fi clients, install firewall rules, provide a WireGuard tunnel, or route household traffic. Domain, IP, and schedule entries do not affect network traffic by themselves. AdGuard integrations only affect DNS requests that already reach the configured AdGuard Home server.
