"""Enforcement backend interface and the Linux nftables implementation.

Backends receive policy input explicitly: a list of normalized rules and the
timestamp to evaluate schedules at.  They never read the dashboard database or
the policy API themselves.
"""
from abc import ABC, abstractmethod
from datetime import datetime
from enum import Enum
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid

GATEWAY_DIR = Path(__file__).resolve().parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

from policy import active_policies_from_rules

DNSMASQ_CONFIG = Path("/etc/kira/dnsmasq.conf")
STATUS_FILE = Path("/run/kira/gateway-status.json")
SESSION_FILE = Path("/run/kira/gateway-session-id")
LEASE_FILE = Path("/var/lib/misc/kira-dnsmasq.leases")
MAX_LEASE_BYTES = 1_048_576
MAX_LEASES = 1000
LOGGER = logging.getLogger("kira.gateway.nftables")


class Capability(str, Enum):
    """Capabilities a gateway backend can provide.

    The snake_case names from the interface are exposed as aliases as well.
    """

    ENFORCE_IP_RULES = "enforce_ip_rules"
    DHCP_RESERVATIONS = "dhcp_reservations"
    TRAFFIC_COUNTERS = "traffic_counters"
    ROUTING_NAT = "routing_nat"


Capability.enforce_ip_rules = Capability.ENFORCE_IP_RULES
Capability.dhcp_reservations = Capability.DHCP_RESERVATIONS
Capability.traffic_counters = Capability.TRAFFIC_COUNTERS
Capability.routing_nat = Capability.ROUTING_NAT


class Backend(ABC):
    """Small enforcement surface shared by gateway backends.

    ``rules`` is a sequence of normalized policy rules (mappings, normalized
    tuples, or ``PolicyRule`` objects).  ``now`` is the timestamp used to
    evaluate their schedules.
    """

    @classmethod
    @abstractmethod
    def capabilities(cls):
        """Return the set of capabilities this backend implements."""

    @abstractmethod
    def apply_policy(self, rules, now):
        """Apply the active policy for ``rules`` at ``now``."""

    @abstractmethod
    def get_status(self, rules, now):
        """Return a status payload for ``rules`` at ``now``."""

    @abstractmethod
    def list_leases(self):
        """Return DHCP leases known to this backend."""

    @abstractmethod
    def plan(self, rules, now):
        """Render a side-effect-free plan for ``rules`` at ``now``."""


def nft_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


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


def all_counter_values(nft):
    result = subprocess.run([nft, "list", "counters", "table", "inet", "kira"], text=True, capture_output=True)
    values = {}
    for name, packets, byte_count in re.findall(r"counter\s+([A-Za-z0-9_]+)\s*\{\s*packets\s+(\d+)\s+bytes\s+(\d+)", result.stdout, re.S):
        values[name] = {"packets": int(packets), "bytes": int(byte_count)}
    return values


def _active_policies(rules, now):
    if (isinstance(rules, dict) and "rules" not in rules
            and set(rules) <= {"allow", "block"}
            and all(isinstance(value, (list, tuple)) for value in rules.values())):
        return {
            "allow": list(rules.get("allow", ())),
            "block": list(rules.get("block", ())),
        }
    return active_policies_from_rules(rules, now)


def _normalize_owned_capabilities(owned_capabilities):
    if owned_capabilities is None:
        return None
    normalized = set()
    for capability in owned_capabilities:
        if isinstance(capability, Enum):
            name = capability.value
        else:
            name = str(capability).strip().partition(":")[0]
        if name:
            normalized.add(name)
    normalized.add(Capability.ENFORCE_IP_RULES.value)
    return normalized


class NftablesBackend(Backend):
    """Existing Linux nftables, NAT, and DHCP gateway behavior."""

    def __init__(self, config, *, dnsmasq_config=None, status_file=None, session_file=None, lease_file=None):
        self.config = config
        self.dnsmasq_config = Path(dnsmasq_config) if dnsmasq_config is not None else DNSMASQ_CONFIG
        configured_status = config.get("status_path", status_file if status_file is not None else STATUS_FILE)
        self.status_file = Path(configured_status)
        self.session_file = Path(session_file) if session_file is not None else Path(config.get("session_path", SESSION_FILE))
        configured_lease = lease_file if lease_file is not None else config.get("lease_file", LEASE_FILE)
        self.lease_file = Path(configured_lease)

    @classmethod
    def capabilities(cls):
        return {
            Capability.ENFORCE_IP_RULES,
            Capability.DHCP_RESERVATIONS,
            Capability.TRAFFIC_COUNTERS,
            Capability.ROUTING_NAT,
        }

    def _status_payload(self, rules, now, devices, *, include_devices=True):
        config = self.config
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
            result["session_id"] = self.session_file.read_text(encoding="utf-8").strip()
        except OSError:
            result["session_id"] = ""
        policies = _active_policies(rules, now)
        result["active_ip_allow_rules"] = len(policies["allow"])
        result["active_ip_block_rules"] = len(policies["block"])
        counters = all_counter_values(nft)
        result["forwarded"] = counters.get("lan_to_wan", {"packets": 0, "bytes": 0})
        result["blocked"] = counters.get("blocked_traffic", {"packets": 0, "bytes": 0})
        if include_devices:
            gateway_devices = gateway_devices_from_snapshot(devices, config["lan_network"], config["lan_address"])
            result["devices"] = [{
                **device,
                "upload": counters.get(f"device_{device['id']}_up", {"packets": 0, "bytes": 0}),
                "download": counters.get(f"device_{device['id']}_down", {"packets": 0, "bytes": 0}),
            } for device in gateway_devices]
        else:
            result["devices"] = []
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

    def write_status(self, rules, now=None, devices=(), *, record_traffic_history=True):
        status = self.get_status(rules, now, devices, include_devices=record_traffic_history)
        if record_traffic_history and "traffic_database_path" in self.config and self.config.get("backend", "nftables") == "nftables":
            try:
                from traffic_store import record_snapshot
                record_snapshot(self.config["traffic_database_path"], status.get("session_id"), status["devices"])
                status["traffic_history_available"] = True
            except (OSError, ValueError, sqlite3.Error) as error:
                status["traffic_history_available"] = False
                status["traffic_history_error"] = str(error)[:240]
        return atomic_write(self.status_file, json.dumps(status, indent=2) + "\n", 0o644)

    def plan(self, rules, now=None, devices=()):
        policies = _active_policies(rules, now)
        return (
            "# nftables rules\n"
            + render_rules(self.config, policies=policies)
            + "\n# dnsmasq DHCP configuration\n"
            + render_dhcp(self.config)
        )

    def apply_policy(self, rules, now=None, devices=()):
        config = self.config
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

        policies = _active_policies(rules, now)
        reservations = device_reservations_from_snapshot(devices, config["lan_network"], config["lan_address"])
        dhcp_config = render_dhcp(config, reservations)
        atomic_write(self.dnsmasq_config, dhcp_config, 0o640)
        command([dnsmasq, "--test", f"--conf-file={self.dnsmasq_config}"])
        table_state = {}
        for family, name, key in (("inet", "kira", "inet"), ("ip", "kira_nat", "nat")):
            check = subprocess.run([nft, "list", "table", family, name], text=True, capture_output=True)
            if check.returncode == 0:
                table_state[key] = True
            elif "Operation not permitted" in check.stderr:
                raise RuntimeError(check.stderr.strip())
        gateway_devices = gateway_devices_from_snapshot(devices, config["lan_network"], config["lan_address"])
        nft_rules = render_rules(config, table_state, policies, gateway_devices)
        command([nft, "-c", "-f", "-"], nft_rules)
        command([ip, "address", "replace", f"{config['lan_address']}/{config['lan_network'].prefixlen}", "dev", config["lan_interface"]])
        command([ip, "link", "set", "dev", config["lan_interface"], "up"])
        command([nft, "-f", "-"], nft_rules)
        command([sysctl, "-w", "net.ipv4.ip_forward=1"])
        atomic_write(self.session_file, str(uuid.uuid4()) + "\n", 0o644)
        self.write_status(rules, now, devices)

    def sync_policy(self, rules, now=None, devices=(), owned_capabilities=None, fetch_failed=False):
        config = self.config
        require_root_linux()
        nft = shutil.which("nft")
        if not nft:
            raise RuntimeError("Install nftables before syncing IP rules")
        owned = _normalize_owned_capabilities(owned_capabilities)
        owns_counters = owned is None or Capability.TRAFFIC_COUNTERS.value in owned
        owns_dhcp = owned is None or Capability.DHCP_RESERVATIONS.value in owned
        owns_routing = owned is None or Capability.ROUTING_NAT.value in owned

        # enforce_ip_rules always runs regardless of assignment.
        policies = _active_policies(rules, now)
        script = render_policy_sync(policies)
        command([nft, "-c", "-f", "-"], script)
        command([nft, "-f", "-"], script)

        try:
            previous_status = json.loads(self.status_file.read_text(encoding="utf-8"))
            previous_devices = previous_status.get("devices", []) if isinstance(previous_status, dict) else []
        except (OSError, ValueError, json.JSONDecodeError):
            previous_devices = []

        if owns_counters:
            gateway_devices = gateway_devices_from_snapshot(devices, config["lan_network"], config["lan_address"])
            device_script = render_device_sync(previous_devices, gateway_devices, config)
        else:
            device_script = render_device_sync(previous_devices, [], config) if previous_devices else ""
            if device_script:
                LOGGER.info("Released traffic_counters capability: clearing counters for %d device(s)", len(previous_devices))
            else:
                LOGGER.info("Skipping traffic_counters sync: capability not owned")
        if device_script:
            command([nft, "-c", "-f", "-"], device_script)
            command([nft, "-f", "-"], device_script)

        if owns_dhcp:
            reservations = device_reservations_from_snapshot(devices, config["lan_network"], config["lan_address"])
            dhcp_config = render_dhcp(config, reservations)
            if atomic_write(self.dnsmasq_config, dhcp_config, 0o640):
                active = subprocess.run(["systemctl", "is-active", "--quiet", "kira-dhcp.service"], capture_output=True)
                if active.returncode == 0:
                    command(["systemctl", "restart", "kira-dhcp.service"])
        elif self.dnsmasq_config.exists():
            dhcp_config = render_dhcp(config, ())
            if atomic_write(self.dnsmasq_config, dhcp_config, 0o640):
                LOGGER.info("Released dhcp_reservations capability: removed managed reservations from %s", self.dnsmasq_config)
                active = subprocess.run(["systemctl", "is-active", "--quiet", "kira-dhcp.service"], capture_output=True)
                if active.returncode == 0:
                    command(["systemctl", "restart", "kira-dhcp.service"])
            else:
                LOGGER.info("Skipping dhcp_reservations sync: capability not owned")
        else:
            LOGGER.info("Skipping dhcp_reservations sync: capability not owned")

        if not owns_routing:
            if fetch_failed:
                LOGGER.warning("Skipping routing_nat release because control plane fetch failed")
            else:
                check = subprocess.run([nft, "list", "table", "ip", "kira_nat"], text=True, capture_output=True)
                if check.returncode == 0:
                    result = subprocess.run([nft, "delete", "table", "ip", "kira_nat"], text=True, capture_output=True)
                    if result.returncode != 0 and "No such file or directory" not in result.stderr:
                        raise RuntimeError(result.stderr.strip())
                    sysctl = shutil.which("sysctl")
                    if sysctl:
                        command([sysctl, "-w", "net.ipv4.ip_forward=0"])
                    LOGGER.warning("Released routing_nat capability: removed kira_nat table and disabled IPv4 forwarding")
                else:
                    LOGGER.info("Skipping routing_nat release: kira_nat table not present")

        self.write_status(rules, now, devices, record_traffic_history=owns_counters)
        LOGGER.info(
            "nftables policy sync applied allow_networks=%d block_networks=%d device_rules_changed=%s",
            len(policies["allow"]), len(policies["block"]), bool(device_script),
        )
        return policies

    def stop(self, rules=(), now=None, devices=()):
        config = self.config
        require_root_linux()
        nft = shutil.which("nft")
        ip = shutil.which("ip")
        sysctl = shutil.which("sysctl")
        if not all((nft, ip, sysctl)):
            raise RuntimeError("Install iproute2, nftables, and procps before stopping the gateway")
        self.write_status(rules, now, devices)
        for family, name in (("inet", "kira"), ("ip", "kira_nat")):
            result = subprocess.run([nft, "delete", "table", family, name], text=True, capture_output=True)
            if result.returncode != 0 and "No such file or directory" not in result.stderr:
                raise RuntimeError(result.stderr.strip())
        network = config["lan_network"]
        subprocess.run([ip, "address", "del", f"{config['lan_address']}/{network.prefixlen}", "dev", config["lan_interface"]], text=True, capture_output=True)
        command([sysctl, "-w", "net.ipv4.ip_forward=0"])
        self.write_status(rules, now, devices)

    def get_status(self, rules, now=None, devices=(), *, include_devices=True):
        return self._status_payload(rules, now, devices, include_devices=include_devices)

    def list_leases(self):
        path = self.lease_file
        if not path.is_file():
            return []
        if path.stat().st_size > MAX_LEASE_BYTES:
            raise ValueError("DHCP lease file is too large")
        now = datetime.now().timestamp()
        leases = []
        with path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                if len(leases) >= MAX_LEASES:
                    break
                fields = line.split(maxsplit=4)
                if len(fields) < 4:
                    continue
                try:
                    expires = int(fields[0])
                    mac = fields[1].lower().replace("-", ":")
                    address = str(ipaddress.ip_address(fields[2]))
                except (ValueError, TypeError):
                    continue
                if (ipaddress.ip_address(address).version != 4
                        or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)):
                    continue
                if expires not in (0, 0x7FFFFFFF) and expires <= now:
                    continue
                hostname = fields[3] if fields[3] not in ("*", "-") else ""
                leases.append({
                    "address": address,
                    "mac": mac,
                    "hostname": hostname[:255],
                    "expires_at": "Static" if expires in (0, 0x7FFFFFFF) else datetime.fromtimestamp(expires).astimezone().isoformat(timespec="minutes"),
                })
        return leases


def __getattr__(name):
    """Lazily expose the OPNsense backend without importing it at load time."""
    if name == "OPNsenseBackend":
        from opnsense import OPNsenseBackend as backend_class
        return backend_class
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
