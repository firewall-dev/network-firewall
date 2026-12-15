#!/usr/bin/env python3
"""Render and apply KIRA's isolated Linux IPv4 gateway firewall."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

DEFAULT_CONFIG = Path("/etc/kira/gateway.json")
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
    if network.version != 4:
        raise ValueError("This gateway currently routes IPv4 only")
    return {"wan_interface": wan, "lan_interface": lan, "lan_network": network}


def nft_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_rules(config, table_exists=False):
    wan = nft_quote(config["wan_interface"])
    lan = nft_quote(config["lan_interface"])
    cidr = config["lan_network"]
    lines = []
    if table_exists:
        lines.extend(("delete table inet kira", "delete table ip kira_nat"))
    lines.extend((
        "table inet kira {",
        "  chain input {",
        "    type filter hook input priority filter; policy drop;",
        '    iifname "lo" accept',
        "    ct state established,related accept",
        f"    iifname {lan} ip saddr {cidr} accept",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
        "    ct state established,related accept",
        f"    iifname {lan} oifname {wan} ip saddr {cidr} accept",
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


def command(args, input_text=None):
    return subprocess.run(args, input=input_text, text=True, check=True, capture_output=True)


def apply_config(config):
    if sys.platform != "linux":
        raise RuntimeError("Applying gateway rules requires Linux")
    if os.geteuid() != 0:
        raise RuntimeError("Run apply with sudo so KIRA can manage nftables and IPv4 forwarding")
    existing = subprocess.run(["nft", "list", "table", "inet", "kira"], text=True, capture_output=True)
    table_exists = existing.returncode == 0
    if table_exists:
        nat = subprocess.run(["nft", "list", "table", "ip", "kira_nat"], text=True, capture_output=True)
        if nat.returncode != 0:
            raise RuntimeError("Found inet kira table without ip kira_nat; inspect nftables before applying")
    rules = render_rules(config, table_exists)
    command(["nft", "-c", "-f", "-"], rules)
    command(["nft", "-f", "-"], rules)
    command(["sysctl", "-w", "net.ipv4.ip_forward=1"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    options = parser.parse_args()
    try:
        config = load_config(options.config)
        if options.action == "plan":
            print(render_rules(config), end="")
            return 0
        apply_config(config)
        print("KIRA gateway rules applied. IPv4 forwarding is enabled.")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError, RuntimeError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)
        print(f"kira-gateway: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
