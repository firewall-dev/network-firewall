OPNsense backend: harden operational safety for production deployments

This commit addresses four operational safety requirements for the KIRA
OPNsense enforcement agent:

1. **Resilient policy fetching**: Added retry with exponential backoff in
   `opnsense_apply()` when the central policy API is unreachable. Configurable
   via `policy_source.retries` (default 2) and `policy_source.retry_backoff`
   (default 0.25s). Persistent failures write a degraded status file so the
   dashboard can surface the outage.

2. **Structured logging without credentials**: All sync operations now log
   detailed INFO/ERROR messages including sync counts, timing, and error
   details. Logging uses dedicated loggers (`kira.gateway.opnsense.apply`,
   `kira.gateway.opnsense.status`, `kira.gateway.opnsense.stop`) and never
   emits secrets (validated by tests).

3. **Enhanced status file for debugging**: On any failure, the status file
   written to `/run/kira/gateway-status.json` now includes `available=false`,
   `degraded=true`, and an `errors[]` array with the failure reason. This
   covers policy fetch failures, OPNsense API outages, and sync errors.

4. **Self-lockout prevention**: The permanent admin reachability rule
   (sequence 1, destination `lanip`, action `pass`) is always created first
   and never removed by `stop()`. Tests verify it survives empty policies,
   invalid policies, and schedule deactivation.

Additional improvements:
- `HttpPolicySource` now retries transient HTTP 5xx and network errors
  with bounded backoff
- State file validation accepts `admin` rule key in rules section
- Reconciliation iterates only over `desired_alias`/`desired_rule` keys
- `plan()` accepts optional timestamp for schedule evaluation
- Nftables backend also logs sync summary for parity

Tests added (45 pass, 1 skipped):
- Retry logic and degraded status on policy fetch failure
- Structured logging without credential leakage
- Admin rule sequence and lanip destination verification
- Local-time schedule evaluation including overnight windows
- OPNsense API outage leaves last-known-good policy untouched