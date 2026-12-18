# OPNsense backend design

## Current gateway responsibilities

`deploy/gateway/kira-gateway.py` is a standalone Python agent driven by the
`plan`, `apply`, `sync`, `status`, and `stop` actions. Today it does all of the
following on the Linux gateway host:

- **Policy loading:** reads `rules` from the KIRA SQLite database
  (`database_path`) with `rule_type='ip'`, returning IPv4 allow/block networks.
- **Schedule evaluation:** evaluates `schedule_enabled`, `schedule_days`,
  `start_time`, and `end_time` using the host's local clock, including overnight
  windows, and collapses adjacent networks per action.
- **nftables enforcement:** renders and loads the `inet kira` filter table
  (input/forward default-drop chains, allow/block destination sets, device
  counters) and the `ip kira_nat` postrouting masquerade table. `apply` also
  configures the LAN address and IPv4 forwarding; `sync` refreshes policy sets
  and device counters.
- **DHCP reservations:** reads devices with MAC/IP pairs from SQLite, renders
  `/etc/kira/dnsmasq.conf`, validates it with `dnsmasq --test`, and restarts
  `kira-dhcp.service` when reservations change.
- **Status file:** writes `/run/kira/gateway-status.json` with route,
  forwarding, table, service, policy-count, counter, and per-device traffic
  fields. It also records counter snapshots to the traffic history database.

The systemd units invoke the agent as oneshot `apply`/`stop` for
`kira-gateway.service`, run `sync` once a minute from
`kira-policy-sync.timer`, and keep DHCP in a separate `kira-dhcp.service`.
`gateway.example.json` contains only Linux interface, LAN/DHCP, database, and
traffic-store paths. `tests/test_server.py` covers dashboard/API behavior and
SQLite migrations; there are currently no gateway unit tests.

## Proposed Backend interface

Keep the agent CLI and shared policy/status plumbing, and put enforcement
operations behind a small interface implemented by `NftablesBackend` and
`OpnsenseBackend` (for example a `Backend` protocol/ABC in
`deploy/gateway/backends.py`). Each backend is constructed from validated
backend-specific config plus a shared `PolicySource`.

```python
class Backend(Protocol):
    def plan(self, policies: PolicySet) -> object: ...
    def apply(self, policies: PolicySet, devices: list[Device]) -> None: ...
    def sync(self, policies: PolicySet, devices: list[Device]) -> SyncResult: ...
    def status(self, policies: PolicySet, devices: list[Device]) -> dict: ...
    def stop(self) -> None: ...
```

- `PolicySet` is the shared result of evaluating active schedules:
  collapsed `allow` and `block` IPv4 network lists.
- `apply` performs one-time backend setup (nftables tables/address/forwarding;
  OPNsense ensuring owned aliases/firewall rules exist).
- `sync` is idempotent and timer-safe: update scheduled policy, update
  device-related state where supported, and return counts/changes.
- `status` returns the gateway status payload fields relevant to the backend.
- `stop` tears down only resources owned by KIRA.

Backend selection comes from config (for example `"backend": "nftables"` by
default, `"backend": "opnsense"` for OPNsense). Backend-specific config is
validated before constructing the implementation.

## Shared vs backend-owned responsibilities

**Stay shared (outside the Backend interface):**

- CLI action parsing, config loading/validation, backend selection, and error
  reporting.
- **Policy input behind a `PolicySource` interface:** file/HTTP JSON sources
  for the future Spring Boot/Keycloak API, with the legacy SQLite adapter kept
  only for existing nftables installs. New code does not import `server.py` or
  require SQLite.
- Local-time schedule evaluation, CIDR validation/normalization, network
  collapsing, and allow/block policy set construction.
- Device inventory normalization/filtering (LAN membership, MAC validation),
  status-file writing/schema envelope, and periodic snapshot bookkeeping.
- OPNsense credential resolution on the agent host (env/file references), so
  secrets never enter logs, status output, or dashboard/API payloads.

**Move behind each Backend implementation:**

- Rendering/applying enforcement objects and their ordering:
  - nftables: `inet kira`/`ip kira_nat` rules, sets, counters, NAT, LAN address,
    IPv4 forwarding.
  - OPNsense: only KIRA-created firewall aliases and filter rules via REST API;
    OPNsense retains ownership of routing, NAT, and DHCP.
- Backend-specific counters/health probes in status output (nftables counters
  vs. OPNsense object/ownership state).
- Backend-specific state/ownership tracking and cleanup on `stop`
  (nftables tables/address vs. tracked OPNsense object UUIDs).
- Backend-specific prerequisites and side effects:
  - nftables: dnsmasq config/reservations, interface/routing checks, sysctl.
  - OPNsense: tracked ownership markers/state file, API error handling, alias
    reconfigure/filter apply.
- Optional backend-specific traffic collection if OPNsense counters/history are
  added later.

DHCP reservations remain a Linux/nftables concern initially; the shared
interface can pass normalized devices for backends that need them.

## Capability model and control plane

Each gateway backend declares the capabilities it implements:

- Linux/nftables (`NftablesBackend`): `enforce_ip_rules`, `dhcp_reservations`,
  `traffic_counters`, `routing_nat`
- OPNsense (`OPNsenseBackend`): `enforce_ip_rules`

LAN-scoped capabilities (`routing_nat`, `dhcp_reservations`) carry a LAN
qualifier such as `routing_nat:192.168.50.0/24`. Non-scoped capabilities
(`enforce_ip_rules`, `traffic_counters`) have a single owner.

An optional `control_plane` section in `gateway.json` points each agent at the
dashboard's control plane API (the `server.py` API). The agent registers its
`id`, `backend_type`, and `capabilities` on start (`POST /api/agents/register`)
and pushes its collected status after every `apply`/`sync`
(`POST /api/agents/<id>/status`). The control plane resolves, for each
capability, which single agent owns it
(`GET /api/agents/ownership`). If two agents claim the same LAN-scoped
capability, it is marked as a conflict and the dashboard shows a warning
banner.

The `control_plane` section supports `url` plus `token`, `token_env`, or
`token_file`, mirroring OPNsense credential handling; without it, the agent
keeps working unchanged and writes its local status file as today. The bearer
token is sent only in the `Authorization` header and never appears in logs or
status output. Agent ids persist in `/var/lib/kira/agent-id`.

## Open questions

1. **Policy API contract:** what endpoint/payload will the Spring Boot API
   expose (rules with schedules vs. pre-evaluated active networks), and how
   should Keycloak service tokens be supplied and refreshed on the agent host?
2. **OPNsense default policy:** how should KIRA block/allow rules coexist with
   existing OPNsense allow-LAN rules and rule ordering/sequence, and which rule
   takes precedence when allow and block networks overlap?
3. **Status semantics:** resolved by the capabilities approach — OPNsense
   status reports a reduced, backend-specific schema (ackend, vailable,
   ctive, interface, source_network, rule counts, tracked objects) that
   the dashboard understands and the control plane uses for ownership; live
   forwarding/NAT booleans and per-device counters remain Linux/nftables-only.
4. **Ownership and recovery:** where should OPNsense object UUID state live
   (e.g. `/var/lib/kira/...`), should an ownership marker be embedded in
   descriptions, and what is the recovery procedure if the state file is lost
   while KIRA objects remain?
5. **Scope of `apply`/`stop`:** should OPNsense `stop` delete only KIRA rules
   and aliases, leave them in place, or also disable the policy timer? Should
   the agent ever manage OPNsense DHCP/routing/NAT, or explicitly never touch
   them?
6. **Schedules and timezone:** local time of the agent host is preserved today;
   is that still the intended timezone when OPNsense is the enforcement point?
7. **Testing:** add dedicated gateway/backend tests (not only
   `tests/test_server.py`), including mocked OPNsense API tests and migration
   coverage for existing SQLite configs.
