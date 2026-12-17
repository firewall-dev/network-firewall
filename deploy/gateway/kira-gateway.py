#!/usr/bin/env python3
"""Configure KIRA's Linux IPv4 router, NAT firewall, and DHCP service."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, time
from urllib.parse import quote

GATEWAY_DIR = Path(__file__).resolve().parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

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
    if not isinstance(status_value, str) or not Path(status_value).is_absolute():
        raise ValueError("status_path must be an absolute path")
    config["backend"] = backend
    config["status_path"] = Path(status_value)
    return config


def _validate_credential_reference(section, field):
    present = [key for key in (field, f"{field}_env", f"{field}_file") if key in section]
    if len(present) > 1:
        raise ValueError(f"Configure only one of {field}, {field}_env, and {field}_file")
    if field in section and not isinstance(section[field], str):
        raise ValueError(f"opnsense.{field} must be a string")
    if f"{field}_env" in section:
        value = section[f"{field}_env"]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"opnsense.{field}_env must name an environment variable")
    if f"{field}_file" in section:
        value = section[f"{field}_file"]
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ValueError(f"opnsense.{field}_file must be an absolute path")


def _load_opnsense_config(data):
    section = data.get("opnsense")
    if not isinstance(section, dict):
        raise ValueError("opnsense must be a JSON object")
    url = validate_api_url(section.get("url"), "opnsense.url")
    _validate_credential_reference(section, "api_key")
    _validate_credential_reference(section, "api_secret")
    verify_tls = section.get("verify_tls", True)
    if not isinstance(verify_tls, bool):
        raise ValueError("opnsense.verify_tls must be a boolean")
    ca_file = section.get("ca_file")
    if ca_file is not None and (not isinstance(ca_file, str) or not Path(ca_file).is_absolute()):
        raise ValueError("opnsense.ca_file must be an absolute path")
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
    timeout = section.get("timeout", 15)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("opnsense.timeout must be a positive number")
    sequence = section.get("sequence")
    if sequence is not None and (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1):
        raise ValueError("opnsense.sequence must be a positive integer")
    state_value = section.get("state_path", data.get("state_path", str(OPNSENSE_STATE_FILE)))
    if not isinstance(state_value, str) or not Path(state_value).is_absolute():
        raise ValueError("opnsense state_path must be an absolute path")
    wan_interface = section.get("wan_interface", data.get("wan_interface", "OPNsense"))
    if not isinstance(wan_interface, str) or not wan_interface.strip():
        raise ValueError("opnsense.wan_interface must be a non-empty string")
    normalized_section = dict(section)
    normalized_section.update({
        "url": url,
        "verify_tls": verify_tls,
        "ca_file": ca_file,
        "interface": interface,
        "source_network": source_network,
        "timeout": float(timeout),
        "sequence": sequence,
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
    if not isinstance(traffic_value, str) or not Path(traffic_value).is_absolute():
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


def nft_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def load_policy_source(config):
    """Build the configured policy input behind the PolicySource interface."""
    spec = config.get("policy_source")
    if spec is not None:
        return build_policy_source(spec)
    return build_policy_source({"type": "sqlite", "path": str(config["database_path"])})


def policy_snapshot(config):
    snapshot = load_policy_source(config).fetch()
    return snapshot, active_policies_from_snapshot(snapshot)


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


def device_reservations_from_snapshot(devices, lan_network, lan_address):
    reservations = []
    seen = set()
    for device in devices:
        address = device.get("address")
        mac = device.get("mac")
        if not isinstance(address, str) or not isinstance(mac, str) or not mac:
            continue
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


def gateway_devices_from_snapshot(devices, lan_network, lan_address):
    result = []
    for device in devices:
        address = device.get("address")
        if not isinstance(address, str):
            continue
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.version != 4 or ip not in lan_network or ip in (lan_network.network_address, lan_network.broadcast_address) or ip == lan_address:
            continue
        try:
            device_id = int(device.get("id"))
        except (TypeError, ValueError):
            continue
        result.append({
            "id": device_id,
            "name": device.get("name", ""),
            "address": str(ip),
            "mac": device.get("mac", ""),
            "profile": device.get("profile", ""),
        })
    return sorted(result, key=lambda device: device["id"])


def render_device_sync(previous, devices, config):
    previous = {int(item["id"]): item for item in previous if isinstance(item, dict) and str(item.get("id", "")).isdigit()}
    current = {int(item["id"]): item for item in devices}
    if {key: item["address"] for key, item in previous.items()} == {key: item["address"] for key, item in current.items()}:
        return ""
    lan = nft_quote(config["lan_interface"])
    wan = nft_quote(config["wan_interface"])
    lines = ["flush chain inet kira device_counters"]
    for device_id in previous.keys() - current.keys():
        lines.extend((f"delete counter inet kira device_{device_id}_up", f"delete counter inet kira device_{device_id}_down"))
    for device_id in current.keys() - previous.keys():
        lines.extend((f"add counter inet kira device_{device_id}_up", f"add counter inet kira device_{device_id}_down"))
    for device_id, device in current.items():
        address = device["address"]
        lines.append(f"add rule inet kira device_counters iifname {lan} ip saddr {address} counter name device_{device_id}_up")
        lines.append(f"add rule inet kira device_counters iifname {wan} ip daddr {address} ct state established,related counter name device_{device_id}_down")
    return "\n".join(lines) + "\n"


def render_rules(config, existing_tables=(), policies=None, devices=()):
    wan = nft_quote(config["wan_interface"])
    lan = nft_quote(config["lan_interface"])
    cidr = config["lan_network"]
    policies = policies or {"allow": [], "block": []}
    lines = []
    if "inet" in existing_tables:
        lines.append("delete table inet kira")
    if "nat" in existing_tables:
        lines.append("delete table ip kira_nat")
    lines.append("table inet kira {")
    for action, name in (("allow", "allowed_destinations"), ("block", "blocked_destinations")):
        lines.extend((f"  set {name} {{", "    type ipv4_addr", "    flags interval"))
        if policies[action]:
            lines.append("    elements = { " + ", ".join(str(value) for value in policies[action]) + " }")
        lines.extend(("  }",))
    lines.extend((
        "  counter lan_to_wan { }",
        "  counter blocked_traffic { }",
        *(line for device in devices for line in (f"  counter device_{device['id']}_up {{ }}", f"  counter device_{device['id']}_down {{ }}")),
        "  chain device_counters {",
        *(f"    iifname {nft_quote(config['lan_interface'])} ip saddr {device['address']} counter name device_{device['id']}_up" for device in devices),
        *(f"    iifname {nft_quote(config['wan_interface'])} ip daddr {device['address']} ct state established,related counter name device_{device['id']}_down" for device in devices),
        "  }",
        "  chain input {",
        "    type filter hook input priority filter; policy drop;",
        '    iifname "lo" accept',
        "    ct state established,related accept",
        f"    iifname {lan} udp dport 67 accept",
        f"    iifname {lan} ip saddr {cidr} accept",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
        f"    iifname {lan} ip saddr {cidr} ip daddr @blocked_destinations counter name blocked_traffic drop",
        f"    iifname {lan} jump device_counters",
        f"    iifname {wan} jump device_counters",
        f"    iifname {lan} oifname {wan} ip saddr {cidr} ip daddr @allowed_destinations counter name lan_to_wan accept",
        "    ct state established,related counter name lan_to_wan accept",
        f"    iifname {lan} oifname {wan} ip saddr {cidr} counter name lan_to_wan accept",
        "  }",
        "}",
        "table ip kira_nat {",
        "  chain postrouting {",
        "    type nat hook postrouting priority srcnat; policy accept;",
        f"    oifname {wan} ip saddr {cidr} masquerade",
        "  }",
        "}",
        "",
    ))
    return "\n".join(lines)


def render_policy_sync(policies):
    lines = ["flush set inet kira allowed_destinations", "flush set inet kira blocked_destinations"]
    for action, name in (("allow", "allowed_destinations"), ("block", "blocked_destinations")):
        if policies[action]:
            values = ", ".join(str(value) for value in policies[action])
            lines.append(f"add element inet kira {name} {{ {values} }}")
    return "\n".join(lines) + "\n"


def render_dhcp(config, reservations=()):
    network = config["lan_network"]
    lines = [
        f"interface={config['lan_interface']}",
        "bind-interfaces",
        "port=0",
        "dhcp-authoritative",
        f"dhcp-range={config['dhcp_start']},{config['dhcp_end']},{network.netmask},12h",
        f"dhcp-option=option:router,{config['lan_address']}",
        "dhcp-option=option:dns-server," + ",".join(str(address) for address in config["dns_servers"]),
        "dhcp-leasefile=/var/lib/misc/kira-dnsmasq.leases",
    ]
    lines.extend(f"dhcp-host={mac},{address}" for mac, address in reservations)
    return "\n".join(lines) + "\n"


def command(args, input_text=None):
    return subprocess.run(args, input=input_text, text=True, check=True, capture_output=True)


def require_root_linux():
    if sys.platform != "linux":
        raise RuntimeError("Applying gateway settings requires Linux")
    if os.geteuid() != 0:
        raise RuntimeError("Run this action with sudo to manage the network")


def atomic_write(path, content, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if path.read_text(encoding="utf-8") == content:
            return False
    except FileNotFoundError:
        pass
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as target:
        target.write(content)
        temp_path = Path(target.name)
    os.chmod(temp_path, mode)
    os.replace(temp_path, path)
    return True


def apply_config(config, config_path=DEFAULT_CONFIG):
    require_root_linux()
    ip = shutil.which("ip")
    nft = shutil.which("nft")
    sysctl = shutil.which("sysctl")
    dnsmasq = shutil.which("dnsmasq")
    if not all((ip, nft, sysctl, dnsmasq)):
        raise RuntimeError("Install iproute2, nftables, dnsmasq, and procps before applying the gateway")
    for interface in (config["wan_interface"], config["lan_interface"]):
        command([ip, "link", "show", "dev", interface])
    routes = command([ip, "-4", "route", "show", "default"]).stdout.splitlines()
    if not any(re.search(rf"(?:^|\s)dev\s+{re.escape(config['wan_interface'])}(?:\s|$)", route) for route in routes):
        raise RuntimeError(f"No IPv4 default route uses WAN interface {config['wan_interface']}; configure WAN connectivity first")

    snapshot, policies = policy_snapshot(config)
    reservations = device_reservations_from_snapshot(snapshot.devices, config["lan_network"], config["lan_address"])
    dhcp_config = render_dhcp(config, reservations)
    atomic_write(DNSMASQ_CONFIG, dhcp_config, 0o640)
    command([dnsmasq, "--test", f"--conf-file={DNSMASQ_CONFIG}"])
    table_state = {}
    for family, name, key in (("inet", "kira", "inet"), ("ip", "kira_nat", "nat")):
        check = subprocess.run([nft, "list", "table", family, name], text=True, capture_output=True)
        if check.returncode == 0:
            table_state[key] = True
        elif "Operation not permitted" in check.stderr:
            raise RuntimeError(check.stderr.strip())
    devices = gateway_devices_from_snapshot(snapshot.devices, config["lan_network"], config["lan_address"])
    rules = render_rules(config, table_state, policies, devices)
    command([nft, "-c", "-f", "-"], rules)
    command([ip, "address", "replace", f"{config['lan_address']}/{config['lan_network'].prefixlen}", "dev", config["lan_interface"]])
    command([ip, "link", "set", "dev", config["lan_interface"], "up"])
    command([nft, "-f", "-"], rules)
    command([sysctl, "-w", "net.ipv4.ip_forward=1"])
    atomic_write(SESSION_FILE, str(uuid.uuid4()) + "\n", 0o644)
    write_status(config)


def sync_policy(config):
    require_root_linux()
    nft = shutil.which("nft")
    if not nft:
        raise RuntimeError("Install nftables before syncing IP rules")
    snapshot, policies = policy_snapshot(config)
    script = render_policy_sync(policies)
    command([nft, "-c", "-f", "-"], script)
    command([nft, "-f", "-"], script)
    devices = gateway_devices_from_snapshot(snapshot.devices, config["lan_network"], config["lan_address"])
    try:
        previous_status = json.loads(status_path_for(config).read_text(encoding="utf-8"))
        previous_devices = previous_status.get("devices", []) if isinstance(previous_status, dict) else []
    except (OSError, ValueError, json.JSONDecodeError):
        previous_devices = []
    device_script = render_device_sync(previous_devices, devices, config)
    if device_script:
        command([nft, "-c", "-f", "-"], device_script)
        command([nft, "-f", "-"], device_script)
    reservations = device_reservations_from_snapshot(snapshot.devices, config["lan_network"], config["lan_address"])
    dhcp_config = render_dhcp(config, reservations)
    if atomic_write(DNSMASQ_CONFIG, dhcp_config, 0o640):
        active = subprocess.run(["systemctl", "is-active", "--quiet", "kira-dhcp.service"], capture_output=True)
        if active.returncode == 0:
            command(["systemctl", "restart", "kira-dhcp.service"])
    write_status(config)
    return policies


def stop_gateway(config):
    require_root_linux()
    nft = shutil.which("nft")
    ip = shutil.which("ip")
    sysctl = shutil.which("sysctl")
    if not all((nft, ip, sysctl)):
        raise RuntimeError("Install iproute2, nftables, and procps before stopping the gateway")
    write_status(config)
    for family, name in (("inet", "kira"), ("ip", "kira_nat")):
        result = subprocess.run([nft, "delete", "table", family, name], text=True, capture_output=True)
        if result.returncode != 0 and "No such file or directory" not in result.stderr:
            raise RuntimeError(result.stderr.strip())
    network = config["lan_network"]
    subprocess.run([ip, "address", "del", f"{config['lan_address']}/{network.prefixlen}", "dev", config["lan_interface"]], text=True, capture_output=True)
    command([sysctl, "-w", "net.ipv4.ip_forward=0"])
    write_status(config)


def all_counter_values(nft):
    result = subprocess.run([nft, "list", "counters", "table", "inet", "kira"], text=True, capture_output=True)
    values = {}
    for name, packets, byte_count in re.findall(r"counter\s+([A-Za-z0-9_]+)\s*\{\s*packets\s+(\d+)\s+bytes\s+(\d+)", result.stdout, re.S):
        values[name] = {"packets": int(packets), "bytes": int(byte_count)}
    return values


def gateway_status(config):
    if sys.platform != "linux":
        raise RuntimeError("Gateway status is available on Linux")
    ip = shutil.which("ip")
    nft = shutil.which("nft")
    sysctl = shutil.which("sysctl")
    systemctl = shutil.which("systemctl")
    if not all((ip, nft, sysctl, systemctl)):
        raise RuntimeError("Status requires iproute2, nftables, procps, and systemd")
    routes = subprocess.run([ip, "-4", "route", "show", "default"], text=True, capture_output=True)
    forwarding = subprocess.run([sysctl, "-n", "net.ipv4.ip_forward"], text=True, capture_output=True)
    result = {
        "wan_interface": config["wan_interface"],
        "lan_interface": config["lan_interface"],
        "lan_address": f"{config['lan_address']}/{config['lan_network'].prefixlen}",
        "wan_default_route": routes.returncode == 0 and any(
            re.search(rf"(?:^|\s)dev\s+{re.escape(config['wan_interface'])}(?:\s|$)", line)
            for line in routes.stdout.splitlines()
        ),
        "ipv4_forwarding": forwarding.stdout.strip() == "1",
    }
    try:
        result["session_id"] = SESSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        result["session_id"] = ""
    snapshot, policies = policy_snapshot(config)
    result["active_ip_allow_rules"] = len(policies["allow"])
    result["active_ip_block_rules"] = len(policies["block"])
    counters = all_counter_values(nft)
    result["forwarded"] = counters.get("lan_to_wan", {"packets": 0, "bytes": 0})
    result["blocked"] = counters.get("blocked_traffic", {"packets": 0, "bytes": 0})
    devices = gateway_devices_from_snapshot(snapshot.devices, config["lan_network"], config["lan_address"])
    result["devices"] = [{
        **device,
        "upload": counters.get(f"device_{device['id']}_up", {"packets": 0, "bytes": 0}),
        "download": counters.get(f"device_{device['id']}_down", {"packets": 0, "bytes": 0}),
    } for device in devices]
    for family, name, key in (("inet", "kira", "filter_table"), ("ip", "kira_nat", "nat_table")):
        table = subprocess.run([nft, "list", "table", family, name], text=True, capture_output=True)
        result[key] = table.returncode == 0
    for service in ("kira-gateway.service", "kira-dhcp.service", "kira-policy-sync.timer"):
        active = subprocess.run([systemctl, "is-active", service], text=True, capture_output=True)
        result[service.removesuffix(".service")] = active.stdout.strip() or "inactive"
    result["available"] = True
    result["active"] = all((result["wan_default_route"], result["ipv4_forwarding"], result["filter_table"], result["nat_table"])) and result["kira-gateway"] == "active" and result["kira-dhcp"] == "active"
    result["last_updated"] = datetime.now().astimezone().isoformat()
    return result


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


def build_opnsense_backend(config):
    section = config["opnsense"]
    api_key = resolve_secret(section, "api_key", "KIRA_OPNSENSE_API_KEY")
    api_secret = resolve_secret(section, "api_secret", "KIRA_OPNSENSE_API_SECRET")
    client = OPNsenseClient(
        section["url"],
        api_key,
        api_secret,
        timeout=section["timeout"],
        verify_tls=section["verify_tls"],
        ca_file=section.get("ca_file"),
    )
    state_store = StateStore(config["state_path"], section["url"])
    options = {
        "interface": config["interface"],
        "source_network": config["source_network"],
        "sequence": config.get("sequence"),
        "wan_interface": config.get("wan_interface"),
    }
    return OPNsenseBackend(client, state_store, options)


def opnsense_apply(config, action="apply"):
    snapshot, policies = policy_snapshot(config)
    backend = build_opnsense_backend(config)
    result = backend.sync(policies)
    status = backend.status_after_sync(policies, result)
    write_status_value(config, status)
    return policies, result


def opnsense_status(config):
    snapshot, policies = policy_snapshot(config)
    return build_opnsense_backend(config).status(policies)


def opnsense_stop(config):
    backend = build_opnsense_backend(config)
    result = backend.stop()
    status = {
        "backend": "opnsense",
        "available": True,
        "active": False,
        "filter_table": False,
        "nat_table": True,
        "wan_interface": config.get("wan_interface") or "OPNsense",
        "lan_interface": config["interface"],
        "lan_address": config["source_network"],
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
    store = StateStore(config["state_path"], section["url"])
    state = store.load()
    owner_id = state["owner_id"] if state else "assigned-on-apply"
    return {
        "backend": "opnsense",
        "url": section["url"],
        "interface": config["interface"],
        "source_network": config["source_network"],
        "state_path": str(config["state_path"]),
        "aliases": desired_aliases(owner_id, policies),
        "rules": desired_rules(owner_id, {
            "interface": config["interface"],
            "source_network": config["source_network"],
            "sequence": config.get("sequence"),
        }),
        "active_ip_allow_networks": len(policies["allow"]),
        "active_ip_block_networks": len(policies["block"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "sync", "status", "stop"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    options = parser.parse_args()
    try:
        config = load_config(options.config)
        if config.get("backend") == "opnsense":
            if options.action == "plan":
                print(json.dumps(opnsense_plan(config), indent=2))
                return 0
            if options.action == "status":
                print(json.dumps(opnsense_status(config), indent=2))
                return 0
            if options.action == "sync":
                policies, _ = opnsense_apply(config, "sync")
                print(f"Synced {len(policies['allow'])} active allow and {len(policies['block'])} active block IP networks to OPNsense.")
                return 0
            if options.action == "stop":
                opnsense_stop(config)
                print("KIRA OPNsense firewall rules and aliases stopped and removed.")
                return 0
            opnsense_apply(config, "apply")
            print("KIRA OPNsense backend applied: managed aliases and firewall rules are active.")
            return 0
        if options.action == "plan":
            _, policies = policy_snapshot(config)
            print("# nftables rules")
            print(render_rules(config, policies=policies), end="")
            print("\n# dnsmasq DHCP configuration")
            print(render_dhcp(config), end="")
            return 0
        if options.action == "status":
            print(json.dumps(gateway_status(config), indent=2))
            return 0
        if options.action == "sync":
            policies = sync_policy(config)
            print(f"Synced {len(policies['allow'])} active allow and {len(policies['block'])} active block IP networks.")
            return 0
        if options.action == "stop":
            stop_gateway(config)
            print("KIRA gateway firewall and IPv4 forwarding stopped.")
            return 0
        apply_config(config)
        print("KIRA gateway applied: LAN address, DHCP, IPv4 forwarding, firewall, and NAT are active.")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError, RuntimeError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
        print(f"kira-gateway: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
