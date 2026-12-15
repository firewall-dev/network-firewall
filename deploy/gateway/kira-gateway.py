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
from datetime import datetime, time
from urllib.parse import quote

DEFAULT_CONFIG = Path("/etc/kira/gateway.json")
DNSMASQ_CONFIG = Path("/etc/kira/dnsmasq.conf")
STATUS_FILE = Path("/run/kira/gateway-status.json")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def load_config(path):
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict):
        raise ValueError("Gateway configuration must be a JSON object")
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
    return {
        "wan_interface": wan,
        "lan_interface": lan,
        "lan_network": network,
        "lan_address": gateway,
        "dhcp_start": first,
        "dhcp_end": last,
        "dns_servers": dns_servers,
        "database_path": database_path,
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


def active_ip_policies(database_path, now=None):
    policies = {"allow": [], "block": []}
    if not database_path.is_file():
        return policies
    try:
        with sqlite3.connect(f"file:{quote(database_path.as_posix(), safe='/')}?mode=ro", uri=True) as db:
            rows = db.execute("SELECT target,action,schedule_enabled,schedule_days,start_time,end_time FROM rules WHERE rule_type='ip'").fetchall()
    except sqlite3.OperationalError as error:
        if "no such table: rules" in str(error):
            return policies
        raise
    now = now or datetime.now()
    current = now.time()
    today = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[now.weekday()]
    previous = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[(now.weekday() - 1) % 7]
    for target, action, enabled, days, start, end in rows:
        if enabled:
            days = set(days.split(",")) if days else set()
            start_time = time.fromisoformat(start)
            end_time = time.fromisoformat(end)
            if start_time < end_time:
                active = today in days and start_time <= current < end_time
            elif current >= start_time:
                active = today in days
            else:
                active = current < end_time and previous in days
            if not active:
                continue
        network = ipaddress.ip_network(target, strict=False)
        if network.version == 4:
            policies[action].append(network)
    for action in policies:
        policies[action] = list(ipaddress.collapse_addresses(policies[action]))
    return policies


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


def render_rules(config, existing_tables=(), policies=None):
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
        "  chain input {",
        "    type filter hook input priority filter; policy drop;",
        '    iifname "lo" accept',
        "    ct state established,related accept",
        f"    iifname {lan} udp dport 67 accept",
        f"    iifname {lan} ip saddr {cidr} accept",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
        f"    iifname {lan} oifname {wan} ip saddr {cidr} ip daddr @allowed_destinations counter name lan_to_wan accept",
        f"    iifname {lan} oifname {wan} ip saddr {cidr} ip daddr @blocked_destinations counter name blocked_traffic drop",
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

    reservations = device_reservations(config["database_path"], config["lan_network"], config["lan_address"])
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
    policies = active_ip_policies(config["database_path"])
    rules = render_rules(config, table_state, policies)
    command([nft, "-c", "-f", "-"], rules)
    command([ip, "address", "replace", f"{config['lan_address']}/{config['lan_network'].prefixlen}", "dev", config["lan_interface"]])
    command([ip, "link", "set", "dev", config["lan_interface"], "up"])
    command([nft, "-f", "-"], rules)
    command([sysctl, "-w", "net.ipv4.ip_forward=1"])
    write_status(config)


def sync_policy(config):
    require_root_linux()
    nft = shutil.which("nft")
    if not nft:
        raise RuntimeError("Install nftables before syncing IP rules")
    policies = active_ip_policies(config["database_path"])
    script = render_policy_sync(policies)
    command([nft, "-c", "-f", "-"], script)
    command([nft, "-f", "-"], script)
    reservations = device_reservations(config["database_path"], config["lan_network"], config["lan_address"])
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
    for family, name in (("inet", "kira"), ("ip", "kira_nat")):
        result = subprocess.run([nft, "delete", "table", family, name], text=True, capture_output=True)
        if result.returncode != 0 and "No such file or directory" not in result.stderr:
            raise RuntimeError(result.stderr.strip())
    network = config["lan_network"]
    subprocess.run([ip, "address", "del", f"{config['lan_address']}/{network.prefixlen}", "dev", config["lan_interface"]], text=True, capture_output=True)
    command([sysctl, "-w", "net.ipv4.ip_forward=0"])
    write_status(config)


def counter_values(nft, name):
    result = subprocess.run([nft, "list", "counter", "inet", "kira", name], text=True, capture_output=True)
    match = re.search(r"packets\s+(\d+)\s+bytes\s+(\d+)", result.stdout)
    return {"packets": int(match.group(1)), "bytes": int(match.group(2))} if match else {"packets": 0, "bytes": 0}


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
    policies = active_ip_policies(config["database_path"])
    result["active_ip_allow_rules"] = len(policies["allow"])
    result["active_ip_block_rules"] = len(policies["block"])
    result["forwarded"] = counter_values(nft, "lan_to_wan")
    result["blocked"] = counter_values(nft, "blocked_traffic")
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


def write_status(config):
    return atomic_write(STATUS_FILE, json.dumps(gateway_status(config), indent=2) + "\n", 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "sync", "status", "stop"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    options = parser.parse_args()
    try:
        config = load_config(options.config)
        if options.action == "plan":
            print("# nftables rules")
            print(render_rules(config, policies=active_ip_policies(config["database_path"])), end="")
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
