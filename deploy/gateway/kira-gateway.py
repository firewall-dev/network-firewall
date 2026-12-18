#!/usr/bin/env python3
"""Configure KIRA's Linux IPv4 router, NAT firewall, and DHCP service."""
import argparse
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from enum import Enum
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

GATEWAY_DIR = Path(__file__).resolve().parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

from backends import (
    Backend,
    NftablesBackend,
    all_counter_values,
    atomic_write,
    command,
    device_reservations_from_snapshot,
    gateway_devices_from_snapshot,
    nft_quote,
    render_device_sync,
    render_dhcp,
    render_policy_sync,
    render_rules,
    require_root_linux,
)
from opnsense import (
    OPNsenseBackend,
    OPNsenseClient,
    StateStore,
    desired_aliases,
    desired_rules,
)
from policy import (
    active_policies_from_snapshot,
    build_policy_source,
    resolve_secret,
    validate_api_url,
    validate_policy_source_spec,
)

DEFAULT_CONFIG = Path("/etc/kira/gateway.json")
DNSMASQ_CONFIG = Path("/etc/kira/dnsmasq.conf")
STATUS_FILE = Path("/run/kira/gateway-status.json")
SESSION_FILE = Path("/run/kira/gateway-session-id")
OPNSENSE_STATE_FILE = Path("/var/lib/kira/opnsense-state.json")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
OPNSENSE_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
AGENT_ID_FILE = Path("/var/lib/kira/agent-id")
ASSIGNMENT_CACHE_FILE = Path("/var/lib/kira/assignment.json")
CONTROL_PLANE_TIMEOUT = 10
MAX_ASSIGNMENT_BYTES = 1_048_576


def load_config(path):
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict):
        raise ValueError("Gateway configuration must be a JSON object")
    backend = data.get("backend", "nftables")
    if not isinstance(backend, str):
        raise ValueError("backend must be nftables or opnsense")
    backend = backend.strip().lower()
    if backend == "opnsense":
        config = _load_opnsense_config(data)
        if "policy_source" not in data:
            raise ValueError("OPNsense backend requires a policy_source; it does not read the dashboard SQLite database")
        policy_source = validate_policy_source_spec(data["policy_source"])
        if policy_source["type"] == "sqlite":
            raise ValueError("OPNsense backend requires an http or json policy_source, not SQLite")
        config["policy_source"] = policy_source
    elif backend == "nftables":
        config = _load_nftables_config(data)
        if "policy_source" in data:
            config["policy_source"] = validate_policy_source_spec(data["policy_source"])
    else:
        raise ValueError("backend must be nftables or opnsense")
    status_value = data.get("status_path", str(STATUS_FILE))
    if not isinstance(status_value, str) or (not Path(status_value).is_absolute() and not status_value.startswith(("/", "\\"))):
        raise ValueError("status_path must be an absolute path")
    config["backend"] = backend
    config["status_path"] = Path(status_value)
    config["control_plane"] = _load_control_plane(data)
    return config


def _load_control_plane(data):
    """Parse the optional control_plane section.

    ``url`` is the control-plane API base URL. ``token`` may be given inline, as
    an environment-variable name (``token_env``), or as a file path
    (``token_file``), mirroring the existing credential handling.  Credentials
    are resolved at load time and never written to logs or status output.
    """
    section = data.get("control_plane")
    if section is None:
        return None
    if not isinstance(section, dict):
        raise ValueError("control_plane must be a JSON object")
    result = {}
    url = section.get("url")
    if url is not None:
        result["url"] = validate_api_url(url, "control_plane.url")
    if any(key in section for key in ("token", "token_env", "token_file")):
        result["token"] = resolve_secret(section, "token", env_default="KIRA_CONTROL_PLANE_TOKEN")
    assignment_value = section.get("assignment_path", str(ASSIGNMENT_CACHE_FILE))
    if not isinstance(assignment_value, str) or not Path(assignment_value).is_absolute():
        raise ValueError("control_plane.assignment_path must be an absolute path")
    result["assignment_path"] = Path(assignment_value)
    return result


def _capability_name(capability):
    if isinstance(capability, Enum):
        return capability.value
    return str(capability).strip()


def _redact_token(message, token):
    text = str(message)
    if token:
        text = text.replace(token, "[redacted]")
    return text


CONTROL_PLANE_LOGGER = logging.getLogger("kira.gateway.control_plane")


def load_or_create_agent_id(path=AGENT_ID_FILE):
    """Return a stable agent id, creating and persisting one on first use."""
    try:
        stored = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        stored = ""
    except OSError:
        stored = ""
    if stored:
        return stored
    agent_id = str(uuid.uuid4())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(agent_id + "\n", encoding="utf-8")
    except OSError:
        pass
    return agent_id


def _control_plane_request(control_plane, url, payload):
    """POST a JSON payload to the control plane, logging warnings on failure.

    The bearer token is added to the request header only; it is never included
    in log messages or returned data.
    """
    headers = {"Content-Type": "application/json"}
    token = control_plane.get("token")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode()
    request = Request(url, data=data, headers=headers, method="POST")
    try:
        with urlopen(request, timeout=CONTROL_PLANE_TIMEOUT) as response:
            response.read()
    except (HTTPError, URLError, TimeoutError, OSError) as error:
        CONTROL_PLANE_LOGGER.warning("Control plane request failed: %s", _redact_token(error, token))


def _control_plane_get_json(control_plane, url):
    """GET a JSON object from the control plane without exposing credentials."""
    headers = {"Accept": "application/json"}
    token = control_plane.get("token")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, headers=headers, method="GET")
    try:
        with urlopen(request, timeout=CONTROL_PLANE_TIMEOUT) as response:
            raw = response.read(MAX_ASSIGNMENT_BYTES + 1)
    except (HTTPError, URLError, TimeoutError, OSError) as error:
        CONTROL_PLANE_LOGGER.warning("Control plane assignment fetch failed: %s", _redact_token(error, token))
        return None
    if len(raw) > MAX_ASSIGNMENT_BYTES:
        CONTROL_PLANE_LOGGER.warning("Control plane assignment response too large")
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        CONTROL_PLANE_LOGGER.warning("Control plane assignment response was invalid JSON: %s", _redact_token(error, token))
        return None


def _normalize_assignment_payload(payload):
    if not isinstance(payload, dict):
        return None
    raw_owned = payload.get("owned")
    if not isinstance(raw_owned, list) or any(not isinstance(item, str) for item in raw_owned):
        return None
    raw_released = payload.get("released", [])
    if not isinstance(raw_released, list) or any(not isinstance(item, str) for item in raw_released):
        return None
    raw_conflicts = payload.get("conflicts", [])
    if not isinstance(raw_conflicts, list) or any(not isinstance(item, str) for item in raw_conflicts):
        return None
    owned = sorted({item.strip().partition(":")[0] for item in raw_owned if item.strip()} | {"enforce_ip_rules"})
    released = sorted({item.strip().partition(":")[0] for item in raw_released if item.strip()} - {"enforce_ip_rules"})
    conflicts = sorted({item.strip().partition(":")[0] for item in raw_conflicts if item.strip()})
    return {"owned": owned, "released": released, "conflicts": conflicts}


def assignment_cache_path_for(config):
    control_plane = config.get("control_plane") or {}
    return Path(control_plane.get("assignment_path", ASSIGNMENT_CACHE_FILE))


def _load_assignment_cache(cache_path):
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    return _normalize_assignment_payload(payload)


def fetch_agent_assignment(config, agent_id, cache_path=None):
    """Fetch this agent's capability assignment, falling back to local cache or None.

    Returns ``None`` when no control plane is configured, or when the control
    plane is unreachable and no valid cached assignment exists (preserving
    legacy behavior from config).
    """
    control_plane = config.get("control_plane")
    if not control_plane or not control_plane.get("url"):
        return None
    cache_path = Path(cache_path) if cache_path is not None else assignment_cache_path_for(config)
    url = control_plane["url"].rstrip("/") + f"/api/agents/{agent_id}/assignment"
    payload = _control_plane_get_json(control_plane, url)
    normalized = _normalize_assignment_payload(payload) if payload is not None else None
    if normalized is not None:
        cache_record = {
            "agent_id": agent_id,
            "owned": normalized["owned"],
            "released": normalized["released"],
            "conflicts": normalized["conflicts"],
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            atomic_write(cache_path, json.dumps(cache_record, indent=2) + "\n", 0o644)
        except OSError as error:
            CONTROL_PLANE_LOGGER.warning("Could not write assignment cache %s: %s", cache_path, error)
        return {**normalized, "source": "control_plane", "fetch_failed": False}
    cached = _load_assignment_cache(cache_path)
    if cached is not None:
        CONTROL_PLANE_LOGGER.warning("Control plane unavailable; using cached assignment from %s", cache_path)
        return {**cached, "source": "cache", "fetch_failed": True}
    CONTROL_PLANE_LOGGER.warning("Control plane unavailable and no cached assignment at %s; falling back to config capabilities", cache_path)
    return None


def control_plane_register(config, agent_id, backend_type, capabilities):
    """Register this agent with the control plane, if configured."""
    control_plane = config.get("control_plane")
    if not control_plane or not control_plane.get("url"):
        return
    url = control_plane["url"].rstrip("/") + "/api/agents/register"
    payload = {
        "id": agent_id,
        "backend_type": backend_type,
        "capabilities": sorted({_capability_name(capability) for capability in capabilities}),
    }
    _control_plane_request(control_plane, url, payload)


def control_plane_push_status(config, agent_id, status_payload):
    """Push a status payload to the control plane, if configured."""
    control_plane = config.get("control_plane")
    if not control_plane or not control_plane.get("url"):
        return
    url = control_plane["url"].rstrip("/") + f"/api/agents/{agent_id}/status"
    _control_plane_request(control_plane, url, status_payload)


def push_status_to_control_plane(config, agent_id):
    """Collect the current gateway status and push it to the control plane.

    Collection and delivery failures are logged as warnings and do not interrupt
    enforcement.  The local status file is still written by the caller.
    """
    control_plane = config.get("control_plane")
    if not control_plane or not control_plane.get("url"):
        return
    try:
        if config.get("backend") == "opnsense":
            status = opnsense_status(config)
        else:
            status = gateway_status(config)
    except Exception as error:
        CONTROL_PLANE_LOGGER.warning("Control plane status collection failed: %s", error)
        return
    control_plane_push_status(config, agent_id, status)


def _control_plane_enforce(config, agent_id, backend_name, capabilities, fn, *, with_assignment=False):
    """Register with the control plane on start, optionally fetch assignment, run enforcement, then push status."""
    assignment = None
    if agent_id is not None:
        control_plane_register(config, agent_id, backend_name, capabilities)
        if with_assignment:
            assignment = fetch_agent_assignment(config, agent_id)
    result = fn(assignment) if with_assignment else fn()
    if agent_id is not None:
        push_status_to_control_plane(config, agent_id)
    return result


def _load_opnsense_config(data):
    section = data.get("opnsense")
    if not isinstance(section, dict):
        raise ValueError("opnsense must be a JSON object")
    forbidden = {"api_key", "api_secret", "api_key_file", "api_secret_file"}.intersection(section)
    if forbidden:
        raise ValueError("OPNsense API key and secret must not be stored in gateway.json; use credentials_file or environment variables")
    base_url = validate_api_url(section.get("base_url", section.get("url")), "opnsense.base_url")
    credentials_file = section.get("credentials_file")
    if credentials_file is not None and (not isinstance(credentials_file, str) or not Path(credentials_file).is_absolute()):
        raise ValueError("opnsense.credentials_file must be an absolute path")
    key_env = section.get("api_key_env", "KIRA_OPNSENSE_API_KEY")
    secret_env = section.get("api_secret_env", "KIRA_OPNSENSE_API_SECRET")
    for field, value in (("api_key_env", key_env), ("api_secret_env", secret_env)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"opnsense.{field} must name an environment variable")
    if credentials_file and (("api_key_env" in section) or ("api_secret_env" in section)):
        raise ValueError("Configure credentials_file or environment variable references, not both")
    verify_tls = section.get("verify_tls", True)
    if not isinstance(verify_tls, bool):
        raise ValueError("opnsense.verify_tls must be a boolean")
    ca_bundle = section.get("ca_bundle", section.get("ca_file"))
    if ca_bundle is not None and (not isinstance(ca_bundle, str) or not Path(ca_bundle).is_absolute()):
        raise ValueError("opnsense.ca_bundle must be an absolute path")
    interface = section.get("interface", "lan")
    if not isinstance(interface, str) or not OPNSENSE_INTERFACE_RE.fullmatch(interface):
        raise ValueError("opnsense.interface must be a valid OPNsense interface name")
    source_value = section.get("source_network", section.get("source_cidr", "any"))
    if source_value == "any":
        source_network = "any"
    else:
        try:
            network = ipaddress.ip_network(source_value, strict=False)
        except (ValueError, TypeError) as error:
            raise ValueError("opnsense.source_network must be 'any' or an IPv4 network") from error
        if network.version != 4:
            raise ValueError("opnsense.source_network must be an IPv4 network")
        source_network = str(network)
    timeout = section.get("timeout_seconds", section.get("timeout", 15))
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("opnsense.timeout_seconds must be a positive number")
    retries = section.get("retries", 2)
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 5:
        raise ValueError("opnsense.retries must be an integer between 0 and 5")
    retry_backoff = section.get("retry_backoff", 0.25)
    if isinstance(retry_backoff, bool) or not isinstance(retry_backoff, (int, float)) or retry_backoff < 0:
        raise ValueError("opnsense.retry_backoff must be a non-negative number")
    sequence = section.get("sequence")
    if sequence is not None and (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1):
        raise ValueError("opnsense.sequence must be a positive integer")
    state_value = section.get("state_path", data.get("state_path", str(OPNSENSE_STATE_FILE)))
    if not isinstance(state_value, str) or not Path(state_value).is_absolute():
        raise ValueError("opnsense state_path must be an absolute path")
    wan_interface = section.get("wan_interface", data.get("wan_interface", "OPNsense"))
    if not isinstance(wan_interface, str) or not wan_interface.strip():
        raise ValueError("opnsense.wan_interface must be a non-empty string")
    dhcp_backend = section.get("dhcp_backend", "dnsmasq")
    if dhcp_backend not in ("dnsmasq", "kea", "dhcpv4"):
        raise ValueError("opnsense.dhcp_backend must be dnsmasq, kea, or dhcpv4")
    normalized_section = dict(section)
    normalized_section.update({
        "base_url": base_url,
        "verify_tls": verify_tls,
        "ca_bundle": ca_bundle,
        "interface": interface,
        "source_network": source_network,
        "timeout": float(timeout),
        "timeout_seconds": float(timeout),
        "retries": retries,
        "retry_backoff": float(retry_backoff),
        "credentials_file": credentials_file,
        "api_key_env": key_env,
        "api_secret_env": secret_env,
        "sequence": sequence,
        "dhcp_backend": dhcp_backend,
    })
    return {
        "opnsense": normalized_section,
        "interface": interface,
        "source_network": source_network,
        "sequence": sequence,
        "wan_interface": wan_interface,
        "state_path": Path(state_value),
    }


def _load_nftables_config(data):
    wan = data.get("wan_interface")
    lan = data.get("lan_interface")
    if not isinstance(wan, str) or not IFACE_RE.fullmatch(wan):
        raise ValueError("wan_interface must be a valid Linux interface name")
    if not isinstance(lan, str) or not IFACE_RE.fullmatch(lan):
        raise ValueError("lan_interface must be a valid Linux interface name")
    if wan == lan:
        raise ValueError("WAN and LAN interfaces must be different")
    try:
        network = ipaddress.ip_network(data.get("lan_cidr", ""), strict=True)
    except ValueError as error:
        raise ValueError("lan_cidr must be a canonical IPv4 network, such as 192.168.50.0/24") from error
    if network.version != 4 or network.num_addresses < 4:
        raise ValueError("This gateway requires an IPv4 LAN subnet with at least four addresses")
    gateway = _ipv4(data.get("lan_address"), "lan_address")
    if gateway not in network or gateway in (network.network_address, network.broadcast_address):
        raise ValueError("lan_address must be a usable address inside lan_cidr")
    first = _ipv4(data.get("dhcp_start"), "dhcp_start")
    last = _ipv4(data.get("dhcp_end"), "dhcp_end")
    if first not in network or last not in network or first in (network.network_address, network.broadcast_address) or last in (network.network_address, network.broadcast_address):
        raise ValueError("DHCP range must stay inside the usable addresses of lan_cidr")
    if first > last or first <= gateway <= last or int(last) - int(first) > 4095:
        raise ValueError("DHCP range must be ordered, exclude lan_address, and contain at most 4096 addresses")
    dns_values = data.get("dns_servers", ["1.1.1.1", "9.9.9.9"])
    if not isinstance(dns_values, list) or not 1 <= len(dns_values) <= 4:
        raise ValueError("dns_servers must contain between one and four IPv4 addresses")
    dns_servers = [_ipv4(value, "dns_servers entry") for value in dns_values]
    database_value = data.get("database_path", "/opt/kira/kira.sqlite3")
    if not isinstance(database_value, str):
        raise ValueError("database_path must be an absolute path")
    database_path = Path(database_value)
    if not database_path.is_absolute() and not database_value.startswith("/"):
        raise ValueError("database_path must be an absolute path")
    traffic_value = data.get("traffic_database_path", "/var/lib/kira/gateway-traffic.sqlite3")
    if not isinstance(traffic_value, str) or (not Path(traffic_value).is_absolute() and not traffic_value.startswith("/")):
        raise ValueError("traffic_database_path must be an absolute path")
    return {
        "wan_interface": wan,
        "lan_interface": lan,
        "lan_network": network,
        "lan_address": gateway,
        "dhcp_start": first,
        "dhcp_end": last,
        "dns_servers": dns_servers,
        "database_path": database_path,
        "traffic_database_path": Path(traffic_value),
    }


def _ipv4(value, label):
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError) as error:
        raise ValueError(f"{label} must be a valid IPv4 address") from error
    if address.version != 4 or address.is_unspecified or address.is_multicast:
        raise ValueError(f"{label} must be a usable IPv4 address")
    return address


def load_policy_source(config):
    """Build the configured policy input behind the PolicySource interface."""
    spec = config.get("policy_source")
    if spec is not None:
        return build_policy_source(spec)
    return build_policy_source({"type": "sqlite", "path": str(config["database_path"])})


def policy_snapshot(config, now=None):
    snapshot = load_policy_source(config).fetch()
    return snapshot, active_policies_from_snapshot(snapshot, now)


def active_ip_policies(database_path, now=None):
    """Backwards-compatible helper for legacy SQLite gateway configs."""
    from sqlite_policy import SqlitePolicySource
    snapshot = SqlitePolicySource(Path(database_path)).fetch()
    return active_policies_from_snapshot(snapshot, now)


def device_reservations(database_path, lan_network, lan_address):
    if not database_path.is_file():
        return []
    try:
        with sqlite3.connect(f"file:{quote(database_path.as_posix(), safe='/')}?mode=ro", uri=True) as db:
            rows = db.execute("SELECT address,mac FROM devices WHERE address != '' AND mac != ''").fetchall()
    except sqlite3.OperationalError as error:
        if "no such table: devices" in str(error):
            return []
        raise
    reservations = []
    seen = set()
    for address, mac in rows:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        mac = mac.lower().replace("-", ":")
        if (ip.version != 4 or ip not in lan_network or ip in (lan_network.network_address, lan_network.broadcast_address)
                or ip == lan_address or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)):
            continue
        if mac in seen:
            continue
        seen.add(mac)
        reservations.append((mac, ip))
    return sorted(reservations, key=lambda item: (int(item[1]), item[0]))


def gateway_devices(database_path, lan_network, lan_address):
    if not database_path.is_file():
        return []
    try:
        with sqlite3.connect(f"file:{quote(database_path.as_posix(), safe='/')}?mode=ro", uri=True) as db:
            rows = db.execute("SELECT id,name,address,mac,profile FROM devices WHERE address != ''").fetchall()
    except sqlite3.OperationalError as error:
        if "no such table: devices" in str(error):
            return []
        raise
    devices = []
    for device_id, name, address, mac, profile in rows:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.version != 4 or ip not in lan_network or ip in (lan_network.network_address, lan_network.broadcast_address) or ip == lan_address:
            continue
        devices.append({"id": int(device_id), "name": name, "address": str(ip), "mac": mac, "profile": profile})
    return sorted(devices, key=lambda device: device["id"])


def _nftables_context(config, now=None):
    snapshot = load_policy_source(config).fetch()
    now = now if now is not None else datetime.now()
    return snapshot.rules, now, snapshot.devices


def _nftables_backend(config):
    return NftablesBackend(
        config,
        dnsmasq_config=DNSMASQ_CONFIG,
        status_file=STATUS_FILE,
        session_file=SESSION_FILE,
    )


def apply_config(config, config_path=DEFAULT_CONFIG):
    rules, now, devices = _nftables_context(config)
    _nftables_backend(config).apply_policy(rules, now, devices)


def sync_policy(config, assignment=None):
    rules, now, devices = _nftables_context(config)
    backend = _nftables_backend(config)
    if assignment is None:
        return backend.sync_policy(rules, now, devices)
    return backend.sync_policy(
        rules,
        now,
        devices,
        owned_capabilities=assignment["owned"],
        fetch_failed=assignment.get("fetch_failed", False),
    )


def stop_gateway(config):
    rules, now, devices = _nftables_context(config)
    _nftables_backend(config).stop(rules, now, devices)


def gateway_status(config):
    rules, now, devices = _nftables_context(config)
    return _nftables_backend(config).get_status(rules, now, devices)


def status_path_for(config):
    return Path(config.get("status_path", STATUS_FILE))


def write_status_value(config, status):
    if "traffic_database_path" in config and config.get("backend", "nftables") == "nftables":
        try:
            from traffic_store import record_snapshot
            record_snapshot(config["traffic_database_path"], status.get("session_id"), status["devices"])
            status["traffic_history_available"] = True
        except (OSError, ValueError, sqlite3.Error) as error:
            status["traffic_history_available"] = False
            status["traffic_history_error"] = str(error)[:240]
    return atomic_write(status_path_for(config), json.dumps(status, indent=2) + "\n", 0o644)


def write_status(config):
    status = gateway_status(config)
    return write_status_value(config, status)


def validate_credentials_file_mode(mode, is_posix=None):
    """Reject credential files with any group or other permission bits."""
    if is_posix is None:
        is_posix = os.name == "posix"
    permissions = stat.S_IMODE(mode)
    if is_posix and permissions & 0o077:
        raise ValueError("OPNsense credentials file must not be accessible to group or other users (set mode 0600)")


def read_opnsense_credentials(section):
    credentials_file = section.get("credentials_file")
    if credentials_file:
        path = Path(credentials_file)
        try:
            metadata = path.stat()
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("OPNsense credentials_file must be a regular file")
            validate_credentials_file_mode(metadata.st_mode)
            payload = json.loads(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise ValueError(f"Could not read OPNsense credentials file {path}: {error}") from error
        except json.JSONDecodeError as error:
            raise ValueError(f"OPNsense credentials file {path} must contain valid JSON") from error
        if not isinstance(payload, dict):
            raise ValueError("OPNsense credentials file must be a JSON object")
        api_key, api_secret = payload.get("api_key"), payload.get("api_secret")
    else:
        api_key = os.environ.get(section.get("api_key_env", "KIRA_OPNSENSE_API_KEY"))
        api_secret = os.environ.get(section.get("api_secret_env", "KIRA_OPNSENSE_API_SECRET"))
    if not isinstance(api_key, str) or not api_key.strip() or not isinstance(api_secret, str) or not api_secret.strip():
        raise ValueError("OPNsense API key and secret are required in the configured credentials file or environment variables")
    return api_key.strip(), api_secret.strip()


def build_opnsense_backend(config):
    section = config["opnsense"]
    api_key, api_secret = read_opnsense_credentials(section)
    client = OPNsenseClient(
        section["base_url"],
        api_key,
        api_secret,
        timeout=section["timeout"],
        retries=section["retries"],
        backoff=section["retry_backoff"],
        verify_tls=section["verify_tls"],
        ca_bundle=section.get("ca_bundle"),
    )
    state_store = StateStore(config["state_path"], section["base_url"])
    options = {
        "interface": config["interface"],
        "source_network": config["source_network"],
        "sequence": config.get("sequence"),
        "wan_interface": config.get("wan_interface"),
        "wan_gateway": section.get("wan_gateway"),
        "dhcp_backend": section.get("dhcp_backend", "dnsmasq"),
    }
    return OPNsenseBackend(client, state_store, options)


def opnsense_apply(config, action="apply"):
    logger = logging.getLogger("kira.gateway.opnsense.apply")
    now = datetime.now()
    
    # Fetch policy with retry logic for central API outages
    policy_source_spec = config.get("policy_source", {})
    max_policy_retries = policy_source_spec.get("retries", 2)
    policy_retry_backoff = policy_source_spec.get("retry_backoff", 0.25)
    policy_retries = 0
    snapshot = None
    
    while True:
        try:
            snapshot, policies = policy_snapshot(config, now)
            break
        except RuntimeError as error:
            # Check if this is a retryable error from HttpPolicySource
            error_msg = str(error).lower()
            is_retryable = (
                "could not reach policy api" in error_msg
                or "http 5" in error_msg
                or "connection" in error_msg
                or "timeout" in error_msg
            )
            if is_retryable and policy_retries < max_policy_retries:
                policy_retries += 1
                wait_time = min(policy_retry_backoff * (2 ** (policy_retries - 1)), 2.0)
                logger.warning(
                    "Policy fetch failed (attempt %d/%d): %s; retrying in %.1fs",
                    policy_retries, max_policy_retries, error, wait_time
                )
                time.sleep(wait_time)
                now = datetime.now()  # Update time for schedule evaluation
                continue
            logger.error("Policy fetch failed after %d retries: %s", policy_retries, error)
            # Write degraded status so dashboard knows about the outage
            opnsense_section = config.get("opnsense", {})
            status = {
                "backend": "opnsense",
                "available": False,
                "active": False,
                "degraded": True,
                "wan_interface": config.get("wan_interface") or opnsense_section.get("wan_interface") or "OPNsense",
                "lan_interface": config.get("interface") or opnsense_section.get("interface") or "lan",
                "lan_address": config.get("source_network") or opnsense_section.get("source_network") or "any",
                "errors": [f"Policy fetch failed: {error}"],
                "last_updated": datetime.now().astimezone().isoformat(),
            }
            write_status_value(config, status)
            raise
    
    logger.info(
        "Starting OPNsense policy sync: %d allow, %d block networks (action=%s)",
        len(policies["allow"]), len(policies["block"]), action
    )
    
    backend = build_opnsense_backend(config)
    try:
        result = backend.apply_policy(snapshot.rules, now)
        status = backend.get_status(snapshot.rules, now)
        write_status_value(config, status)
        logger.info(
            "OPNsense policy sync completed: aliases_created=%d, aliases_updated=%d, aliases_deleted=%d, "
            "rules_created=%d, rules_updated=%d, rules_deleted=%d",
            result.get("aliases_created", 0), result.get("aliases_updated", 0), result.get("aliases_deleted", 0),
            result.get("rules_created", 0), result.get("rules_updated", 0), result.get("rules_deleted", 0)
        )
        return policies, result
    except Exception as error:
        logger.error("OPNsense policy sync failed: %s", error)
        # Write status with error for dashboard visibility
        try:
            status = backend.get_status(snapshot.rules, now)
            status["errors"] = [f"Sync failed: {error}"]
            write_status_value(config, status)
        except Exception:
            pass
        raise


def opnsense_status(config):
    logger = logging.getLogger("kira.gateway.opnsense.status")
    now = datetime.now()
    opnsense_section = config.get("opnsense", {})
    try:
        snapshot, _policies = policy_snapshot(config, now)
        status = build_opnsense_backend(config).get_status(snapshot.rules, now)
        write_status_value(config, status)
        logger.debug("OPNsense status updated: available=%s, active=%s", status.get("available"), status.get("active"))
        return status
    except Exception as error:
        logger.error("OPNsense status fetch failed: %s", error)
        status = {
            "backend": "opnsense",
            "available": False,
            "active": False,
            "degraded": True,
            "wan_interface": config.get("wan_interface") or opnsense_section.get("wan_interface") or "OPNsense",
            "lan_interface": config.get("interface") or opnsense_section.get("interface") or "lan",
            "lan_address": config.get("source_network") or opnsense_section.get("source_network") or "any",
            "errors": [f"Status fetch failed: {error}"],
            "last_updated": datetime.now().astimezone().isoformat(),
        }
        write_status_value(config, status)
        raise


def opnsense_stop(config):
    logger = logging.getLogger("kira.gateway.opnsense.stop")
    backend = build_opnsense_backend(config)
    logger.info("Stopping OPNsense backend: removing managed aliases and rules")
    result = backend.stop()
    logger.info(
        "OPNsense backend stopped: aliases_deleted=%d, rules_deleted=%d",
        result.get("aliases_deleted", 0), result.get("rules_deleted", 0)
    )
    opnsense_section = config.get("opnsense", {})
    status = {
        "backend": "opnsense",
        "available": True,
        "active": False,
        "filter_table": False,
        "nat_table": True,
        "wan_interface": config.get("wan_interface") or opnsense_section.get("wan_interface") or "OPNsense",
        "lan_interface": config.get("interface") or opnsense_section.get("interface") or "lan",
        "lan_address": config.get("source_network") or opnsense_section.get("source_network") or "any",
        "active_ip_allow_rules": 0,
        "active_ip_block_rules": 0,
        "forwarded": {"packets": 0, "bytes": 0},
        "blocked": {"packets": 0, "bytes": 0},
        "devices": [],
        "managed_aliases": {},
        "managed_rules": {},
        "last_updated": datetime.now().astimezone().isoformat(),
    }
    write_status_value(config, status)
    return result


def opnsense_plan(config):
    snapshot, policies = policy_snapshot(config)
    section = config["opnsense"]
    base_url = section.get("base_url", section.get("url"))
    store = StateStore(config["state_path"], base_url)
    state = store.load()
    owner_id = state["owner_id"] if state else "assigned-on-apply"
    return {
        "backend": "opnsense",
        "base_url": base_url,
        "interface": config["interface"],
        "source_network": config["source_network"],
        "state_path": str(config["state_path"]),
        "aliases": desired_aliases(owner_id, policies),
        "rules": desired_rules(owner_id, {
            "interface": config["interface"],
            "source_network": config["source_network"],
            "sequence": config.get("sequence"),
        }, policies),
        "active_ip_allow_networks": len(policies["allow"]),
        "active_ip_block_networks": len(policies["block"]),
    }


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "sync", "status", "stop"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--dry-run", action="store_true", help="show the apply plan without changing the gateway")
    options = parser.parse_args()
    try:
        config = load_config(options.config)
        if options.dry_run and options.action != "apply":
            raise ValueError("--dry-run is only supported with the apply action")
        control_plane = config.get("control_plane")
        agent_id = None
        backend_name = config.get("backend", "nftables")
        capabilities = None
        if control_plane and control_plane.get("url"):
            agent_id = load_or_create_agent_id()
            if backend_name == "opnsense":
                capabilities = [_capability_name(capability) for capability in OPNsenseBackend.capabilities()]
            else:
                capabilities = [_capability_name(capability) for capability in NftablesBackend.capabilities()]
        if config.get("backend") == "opnsense":
            if options.action == "plan":
                now = datetime.now()
                snapshot, _ = policy_snapshot(config, now)
                print(build_opnsense_backend(config).plan(snapshot.rules, now))
                return 0
            if options.action == "status":
                print(json.dumps(opnsense_status(config), indent=2))
                return 0
            if options.action == "sync":
                policies, _ = _control_plane_enforce(
                    config, agent_id, backend_name, capabilities,
                    lambda _assignment: opnsense_apply(config, "sync"),
                    with_assignment=True)
                print(f"Synced {len(policies['allow'])} active allow and {len(policies['block'])} active block IP networks to OPNsense.")
                return 0
            if options.action == "stop":
                opnsense_stop(config)
                print("KIRA policy rules and aliases removed; the LAN admin access rule remains active.")
                return 0
            if options.dry_run:
                now = datetime.now()
                snapshot, _ = policy_snapshot(config, now)
                print(build_opnsense_backend(config).plan(snapshot.rules, now))
                return 0
            _control_plane_enforce(
                config, agent_id, backend_name, capabilities,
                lambda: opnsense_apply(config, "apply"))
            print("KIRA OPNsense backend applied: managed aliases and firewall rules are active.")
            return 0
        if options.action == "plan":
            rules, now, devices = _nftables_context(config)
            print(_nftables_backend(config).plan(rules, now), end="")
            return 0
        if options.dry_run:
            rules, now, _devices = _nftables_context(config)
            print(_nftables_backend(config).plan(rules, now), end="")
            return 0
        if options.action == "status":
            print(json.dumps(gateway_status(config), indent=2))
            return 0
        if options.action == "sync":
            def _run_sync(assignment):
                if assignment is None:
                    return sync_policy(config)
                return sync_policy(config, assignment=assignment)

            policies = _control_plane_enforce(
                config, agent_id, backend_name, capabilities,
                _run_sync, with_assignment=True)
            print(f"Synced {len(policies['allow'])} active allow and {len(policies['block'])} active block IP networks.")
            return 0
        if options.action == "stop":
            stop_gateway(config)
            print("KIRA gateway firewall and IPv4 forwarding stopped.")
            return 0
        _control_plane_enforce(
            config, agent_id, backend_name, capabilities,
            lambda: apply_config(config))
        print("KIRA gateway applied: LAN address, DHCP, IPv4 forwarding, firewall, and NAT are active.")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError, RuntimeError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
        print(f"kira-gateway: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
