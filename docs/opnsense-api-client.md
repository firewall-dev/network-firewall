# OPNsense API client

`deploy/gateway/opnsense_client.py` is the shared HTTP transport for OPNsense
API calls. It uses the configured base URL and sends the API key and secret as
HTTP Basic credentials. TLS verification is enabled by default; set `ca_bundle`
(or the compatible `ca_file` setting) to an absolute CA bundle path when the
firewall uses a private certificate authority. The client does not disable TLS
verification unless `verify_tls: false` is explicitly supplied.

The client retries connection failures and HTTP 5xx responses up to the
configured `retries` count (two retries by default), with capped exponential
backoff. It does not retry authentication, not-found, validation, or other 4xx
responses. `timeout` is per attempt.

## Configuration

The gateway refuses API key or secret values in `gateway.json`. Provide both
through environment variables, or store them in a separate JSON file with
permissions set to `0600`. The gateway rejects a credentials file with any
group or other permission bits. Example credentials file:

```json
{"api_key":"replace-me","api_secret":"replace-me"}
```

Gateway configuration uses a credentials file (or the environment variable
references shown here):

```json
{
  "opnsense": {
    "base_url": "https://firewall.example.lan",
    "api_key_env": "KIRA_OPNSENSE_API_KEY",
    "api_secret_env": "KIRA_OPNSENSE_API_SECRET",
    "timeout_seconds": 15,
    "retries": 2,
    "retry_backoff": 0.25,
    "verify_tls": true,
    "ca_bundle": "/etc/kira/opnsense-ca.pem"
  }
}
```

Set either `credentials_file` or the `api_key_env`/`api_secret_env` references,
not both. When no references are supplied, the environment names default to
`KIRA_OPNSENSE_API_KEY` and `KIRA_OPNSENSE_API_SECRET`. `plan` and
`apply --dry-run` read the live OPNsense objects to show the actual diff and
therefore need valid credentials, but they do not write changes.

## Endpoint and version assumptions

Paths were checked against the official OPNsense Community Edition **26.7**
API reference, the current CE API docs when the client was implemented. The
API is modular and some resources require the matching plugin. The DHCP lease
backend is configurable because OPNsense installations can use different DHCP
services. Dnsmasq is the default; Kea and the legacy DHCPv4 plugin are also
available by name.

| Operation | HTTP path | Official API reference |
| --- | --- | --- |
| List aliases | `GET /api/firewall/alias/searchItem` | [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html) |
| Add/update/delete alias | `POST /api/firewall/alias/addItem`, `setItem/{uuid}`, `delItem/{uuid}` | [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html) |
| Reconfigure aliases | `POST /api/firewall/alias/reconfigure` | [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html) |
| List/add/update/delete filter rules | `GET /api/firewall/filter/searchRule`; `POST .../addRule`, `setRule/{uuid}`, `delRule/{uuid}` | [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html) |
| Apply filter rules | `POST /api/firewall/filter/apply` | [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html) |
| Dnsmasq leases | `GET /api/dnsmasq/leases/search` | [Dnsmasq API](https://docs.opnsense.org/development/api/core/dnsmasq.html) |
| Kea leases | `GET /api/kea/leases/search` | [Kea API](https://docs.opnsense.org/development/api/core/kea.html) |
| Legacy ISC DHCPv4 leases | `GET /api/dhcpv4/leases/searchLease` | [DHCPv4 plugin API](https://docs.opnsense.org/development/api/plugins/dhcpv4.html) |
| Gateway status | `GET /api/routes/gateway/status` | [Routes API](https://docs.opnsense.org/development/api/core/routes.html) |
| Interface status | `GET /api/interfaces/overview/interfacesInfo/{details}` or `getInterface/{ifname}` | [Interfaces API](https://docs.opnsense.org/development/api/core/interfaces.html) |

OPNsense documents API paths as `/api/<module>/<controller>/<command>`. The
firewall API reference uses Basic authentication and describes `searchItem`,
`addItem`, `setItem`, `delItem`, and `reconfigure` for aliases and their
equivalents for filter rules. A firewall rule change is staged until `apply` is
called. See the [API overview](https://docs.opnsense.org/development/api.html)
for authentication and request format details.

`tests/test_opnsense_client.py` uses an injected fake HTTP opener. The test
suite does not require an OPNsense appliance or make live network requests.
