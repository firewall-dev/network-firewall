#!/bin/sh
set -eu

CONFIG_PATH="/etc/kira/gateway.json"
SYSTEMD_DIR="/etc/systemd/system"
DATABASE_PATH="/opt/kira/kira.sqlite3"
TRAFFIC_DATABASE_PATH="/var/lib/kira/gateway-traffic.sqlite3"
ENABLE_PROMPT=1
EXPECTED_REPO_DIR="/opt/kira"
DEFAULT_SYSTEMD_DIR="/etc/systemd/system"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GATEWAY_DIR="$SCRIPT_DIR/gateway"

UNITS="kira-gateway.service kira-dhcp.service kira-policy-sync.service kira-policy-sync.timer"

usage() {
    cat <<'EOF'
Usage: sudo ./deploy/install.sh [OPTIONS]

Interactive installer for the KIRA Linux IPv4 gateway (nftables backend).
Detects network interfaces, prompts for WAN and LAN settings, writes
/etc/kira/gateway.json, installs the systemd units, and runs `plan` before
offering to enable anything.

Options:
  --config PATH                 Gateway config path (default: /etc/kira/gateway.json)
  --systemd-dir DIR             systemd unit directory (default: /etc/systemd/system)
  --database-path PATH          KIRA SQLite database path (default: /opt/kira/kira.sqlite3)
  --traffic-database-path PATH  Traffic history SQLite path (default: /var/lib/kira/gateway-traffic.sqlite3)
  --no-enable                   Do not prompt to enable or start systemd units
  -h, --help                    Show this help message and exit
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

warn() {
    echo "Warning: $*" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --config)
            [ "$#" -ge 2 ] || die "--config requires a path"
            CONFIG_PATH="$2"
            shift 2
            ;;
        --config=*)
            CONFIG_PATH="${1#--config=}"
            shift
            ;;
        --systemd-dir)
            [ "$#" -ge 2 ] || die "--systemd-dir requires a directory"
            SYSTEMD_DIR="$2"
            shift 2
            ;;
        --systemd-dir=*)
            SYSTEMD_DIR="${1#--systemd-dir=}"
            shift
            ;;
        --database-path)
            [ "$#" -ge 2 ] || die "--database-path requires a path"
            DATABASE_PATH="$2"
            shift 2
            ;;
        --database-path=*)
            DATABASE_PATH="${1#--database-path=}"
            shift
            ;;
        --traffic-database-path)
            [ "$#" -ge 2 ] || die "--traffic-database-path requires a path"
            TRAFFIC_DATABASE_PATH="$2"
            shift 2
            ;;
        --traffic-database-path=*)
            TRAFFIC_DATABASE_PATH="${1#--traffic-database-path=}"
            shift
            ;;
        --no-enable)
            ENABLE_PROMPT=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (try --help)"
            ;;
    esac
done

case "$CONFIG_PATH" in
    /*) ;;
    *) die "--config must be an absolute path: $CONFIG_PATH" ;;
esac
case "$SYSTEMD_DIR" in
    /*) ;;
    *) die "--systemd-dir must be an absolute path: $SYSTEMD_DIR" ;;
esac
case "$DATABASE_PATH" in
    /*) ;;
    *) die "--database-path must be an absolute path: $DATABASE_PATH" ;;
esac
case "$TRAFFIC_DATABASE_PATH" in
    /*) ;;
    *) die "--traffic-database-path must be an absolute path: $TRAFFIC_DATABASE_PATH" ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
    die "KIRA's Linux gateway installer requires Linux."
fi

for cmd in python3 ip install; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command '$cmd' is not installed."
done

IS_SYSTEM_INSTALL=0
if [ "$SYSTEMD_DIR" = "$DEFAULT_SYSTEMD_DIR" ]; then
    IS_SYSTEM_INSTALL=1
fi

if [ "$IS_SYSTEM_INSTALL" -eq 1 ]; then
    command -v systemctl >/dev/null 2>&1 || die "Required command 'systemctl' is not installed."
    if [ "$(id -u)" -ne 0 ]; then
        die "Run this installer with sudo (for example: sudo ./deploy/install.sh)."
    fi
fi

# Verify source files exist in deploy/gateway/
[ -f "$GATEWAY_DIR/kira-gateway.py" ] || die "Missing $GATEWAY_DIR/kira-gateway.py"
for unit in $UNITS; do
    [ -f "$GATEWAY_DIR/$unit" ] || die "Missing systemd unit $GATEWAY_DIR/$unit"
done

# Check runtime packages needed later to actually run the gateway.
MISSING_PKGS=""
command -v dnsmasq >/dev/null 2>&1 || MISSING_PKGS="${MISSING_PKGS} dnsmasq"
command -v nft >/dev/null 2>&1 || MISSING_PKGS="${MISSING_PKGS} nftables"
command -v sysctl >/dev/null 2>&1 || MISSING_PKGS="${MISSING_PKGS} procps"
if [ -n "$MISSING_PKGS" ]; then
    warn "Missing gateway runtime package(s):$MISSING_PKGS"
    warn "Install them before enabling (Debian/Ubuntu): sudo apt install dnsmasq nftables iproute2 procps"
fi

echo "KIRA Home Gateway Installer"
echo "==========================="
echo

# Detect interfaces, prompt for WAN/LAN and network settings, confirm, and write gateway.json.
rc=0
PY_HELPER=$(mktemp "${TMPDIR:-/tmp}/kira-install.XXXXXX")
trap 'rm -f "$PY_HELPER"' EXIT HUP INT TERM
cat >"$PY_HELPER" <<'PYEOF'
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
CONFIG_PATH = Path(os.environ["KIRA_CONFIG_PATH"])
DEFAULT_DB = os.environ["KIRA_DEFAULT_DB"]
DEFAULT_TRAFFIC_DB = os.environ["KIRA_DEFAULT_TRAFFIC_DB"]


def run_text(args):
    try:
        result = subprocess.run(args, text=True, capture_output=True, check=False)
        return result.stdout if result.returncode == 0 else ""
    except OSError:
        return ""


def detect_default_routes():
    routes = {}
    for line in run_text(["ip", "-4", "route", "show", "default"]).splitlines():
        dev_match = re.search(r"(?:^|\s)dev\s+(\S+)", line)
        if not dev_match:
            continue
        iface = dev_match.group(1).split("@", 1)[0]
        via_match = re.search(r"(?:^|\s)via\s+(\S+)", line)
        routes[iface] = via_match.group(1) if via_match else ""
    return routes


def detect_ipv4_addrs():
    addrs = {}
    for line in run_text(["ip", "-4", "-br", "addr"]).splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        iface = parts[0].split("@", 1)[0]
        addrs[iface] = [tok for tok in parts[2:] if "/" in tok]
    return addrs


def detect_interfaces():
    default_routes = detect_default_routes()
    ipv4_addrs = detect_ipv4_addrs()
    interfaces = []
    seen = set()
    for line in run_text(["ip", "-br", "link"]).splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("@", 1)[0]
        if name == "lo" or name in seen or not IFACE_RE.fullmatch(name):
            continue
        seen.add(name)
        state = parts[1]
        mac = ""
        if len(parts) >= 3 and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", parts[2]):
            mac = parts[2].lower()
        interfaces.append({
            "name": name,
            "state": state,
            "mac": mac,
            "ipv4": ipv4_addrs.get(name, []),
            "is_default_route": name in default_routes,
            "default_gateway": default_routes.get(name, ""),
        })
    return interfaces


def prompt_line(prompt, default=None):
    suffix = f" [{default}]: " if default not in (None, "") else ": "
    value = input(prompt + suffix).strip()
    if not value and default is not None:
        return str(default)
    return value


def prompt_yes_no(prompt, default_yes=False):
    hint = "Y/n" if default_yes else "y/N"
    while True:
        answer = input(f"{prompt} [{hint}]: ").strip().lower()
        if not answer:
            return default_yes
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer y or n.")


def format_interface(iface):
    details = [iface["state"]]
    if iface["mac"]:
        details.append(iface["mac"])
    if iface["ipv4"]:
        details.append("IP " + ", ".join(iface["ipv4"]))
    else:
        details.append("no IPv4")
    if iface["is_default_route"]:
        gw = f" via {iface['default_gateway']}" if iface["default_gateway"] else ""
        details.append(f"default route{gw}")
    return f"{iface['name']} ({'; '.join(details)})"


def choose_interface(interfaces, role_label, default_name=None, exclude=None):
    allowed = [item for item in interfaces if item["name"] != exclude]
    by_name = {item["name"]: item for item in allowed}
    while True:
        raw = prompt_line(role_label, default=default_name)
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(interfaces):
                picked = interfaces[idx - 1]["name"]
                if picked == exclude:
                    print(f"'{picked}' is already selected for the other role. Pick a different interface.")
                    continue
                return picked
        if raw in by_name:
            return raw
        if raw == exclude:
            print(f"'{raw}' is already selected for the other role. Pick a different interface.")
            continue
        print(f"Invalid selection '{raw}'. Enter a number from the list or an interface name.")


def parse_usable_ipv4(raw, label):
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError as error:
        raise ValueError(f"{label} must be a valid IPv4 address") from error
    if addr.version != 4 or addr.is_unspecified or addr.is_multicast:
        raise ValueError(f"{label} must be a usable IPv4 address")
    return addr


def suggest_dhcp_range(network, gateway):
    first_usable = network.network_address + 1
    last_usable = network.broadcast_address - 1
    # Prefer the classic .100-.200 range for /24 and larger subnets when it fits.
    if network.num_addresses >= 256:
        cand_start = network.network_address + 100
        cand_end = network.network_address + 200
        if first_usable <= cand_start <= cand_end <= last_usable and not (cand_start <= gateway <= cand_end):
            return cand_start, cand_end
    # Otherwise pick the largest contiguous usable block excluding the gateway address.
    ranges = []
    if gateway > first_usable:
        ranges.append((first_usable, gateway - 1))
    if gateway < last_usable:
        ranges.append((gateway + 1, last_usable))
    if not ranges:
        raise ValueError(f"{network} has no usable DHCP addresses left after assigning {gateway}")
    start, end = max(ranges, key=lambda pair: int(pair[1]) - int(pair[0]))
    if int(end) - int(start) > 4095:
        end = start + 4095
    return start, end


def prompt_cidr():
    while True:
        raw = prompt_line("LAN IPv4 subnet (CIDR)", "192.168.50.0/24")
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError:
            print("Enter a canonical IPv4 subnet such as 192.168.50.0/24.")
            continue
        if network.version != 4 or network.num_addresses < 4:
            print("The LAN subnet must be IPv4 with at least 4 addresses (for example /24).")
            continue
        return network


def prompt_gateway_address(network):
    default_gw = str(network.network_address + 1)
    while True:
        raw = prompt_line("LAN gateway IP address", default_gw)
        try:
            addr = parse_usable_ipv4(raw, "LAN gateway address")
        except ValueError as error:
            print(error)
            continue
        if addr not in network or addr in (network.network_address, network.broadcast_address):
            print(f"Address must be a usable host inside {network}.")
            continue
        return addr


def prompt_dhcp_range(network, gateway):
    default_start, default_end = suggest_dhcp_range(network, gateway)
    while True:
        raw_start = prompt_line("DHCP range start", str(default_start))
        raw_end = prompt_line("DHCP range end", str(default_end))
        try:
            first = parse_usable_ipv4(raw_start, "DHCP start")
            last = parse_usable_ipv4(raw_end, "DHCP end")
        except ValueError as error:
            print(error)
            continue
        if (first not in network or last not in network
                or first in (network.network_address, network.broadcast_address)
                or last in (network.network_address, network.broadcast_address)):
            print(f"DHCP addresses must be usable hosts inside {network}.")
            continue
        if first > last:
            print("DHCP range start must be less than or equal to DHCP range end.")
            continue
        if first <= gateway <= last:
            print(f"DHCP range must not include the gateway address ({gateway}).")
            continue
        if int(last) - int(first) > 4095:
            print("DHCP range can contain at most 4096 addresses.")
            continue
        return first, last


def prompt_dns_servers():
    while True:
        raw = prompt_line("DNS servers (comma-separated, 1-4 IPv4 addresses)", "1.1.1.1,9.9.9.9")
        parts = [item.strip() for item in raw.split(",") if item.strip()]
        if not 1 <= len(parts) <= 4:
            print("Enter between 1 and 4 IPv4 DNS server addresses.")
            continue
        try:
            servers = [str(parse_usable_ipv4(item, "DNS server")) for item in parts]
        except ValueError as error:
            print(error)
            continue
        return servers


def prompt_abs_path(label, default):
    while True:
        raw = prompt_line(label, default)
        if not raw.startswith("/"):
            print("Enter an absolute path starting with '/'.")
            continue
        return raw


def atomic_write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    content = json.dumps(payload, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".gateway.json.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as target:
            target.write(content)
        os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main():
    if CONFIG_PATH.exists():
        print(f"Existing configuration found at {CONFIG_PATH}.")
        if not prompt_yes_no("Overwrite it (a backup copy will be saved)?", default_yes=False):
            print("Keeping existing configuration. Installation cancelled.")
            return 2
        print()

    interfaces = detect_interfaces()
    if len(interfaces) < 2:
        print("Error: KIRA's Linux gateway requires at least two network interfaces", file=sys.stderr)
        print("(one WAN connected to your upstream router, one LAN for your home devices).", file=sys.stderr)
        if interfaces:
            print("Detected interface(s):", file=sys.stderr)
            for item in interfaces:
                print(f"  - {format_interface(item)}", file=sys.stderr)
        else:
            print("No non-loopback network interfaces were detected.", file=sys.stderr)
        return 1

    print("Detected network interfaces:")
    for index, iface in enumerate(interfaces, start=1):
        print(f"  {index}) {format_interface(iface)}")
    print()

    default_route_ifaces = [item["name"] for item in interfaces if item["is_default_route"]]
    default_wan = default_route_ifaces[0] if len(default_route_ifaces) == 1 else None
    wan = choose_interface(interfaces, "WAN interface (upstream / router)", default_name=default_wan)
    wan_info = next(item for item in interfaces if item["name"] == wan)
    if not wan_info["is_default_route"]:
        print(f"Note: '{wan}' does not currently hold the IPv4 default route.")
        print("      Configure upstream connectivity on it before enabling the gateway.")

    remaining = [item["name"] for item in interfaces if item["name"] != wan]
    default_lan = remaining[0] if len(remaining) == 1 else None
    lan = choose_interface(interfaces, "LAN interface (downstream switch / AP)", default_name=default_lan, exclude=wan)

    print()
    print("LAN network settings (press Enter to accept defaults):")
    network = prompt_cidr()
    gateway = prompt_gateway_address(network)
    dhcp_start, dhcp_end = prompt_dhcp_range(network, gateway)
    dns_servers = prompt_dns_servers()
    database_path = prompt_abs_path("KIRA SQLite database path", DEFAULT_DB)
    traffic_database_path = prompt_abs_path("Traffic history SQLite path", DEFAULT_TRAFFIC_DB)

    config = {
        "backend": "nftables",
        "wan_interface": wan,
        "lan_interface": lan,
        "lan_cidr": str(network),
        "lan_address": str(gateway),
        "dhcp_start": str(dhcp_start),
        "dhcp_end": str(dhcp_end),
        "dns_servers": dns_servers,
        "database_path": database_path,
        "traffic_database_path": traffic_database_path,
    }

    print()
    print("Configuration summary:")
    print(f"  Config file:      {CONFIG_PATH}")
    print(f"  WAN interface:    {wan}")
    print(f"  LAN interface:    {lan}")
    print(f"  LAN subnet:       {config['lan_cidr']}")
    print(f"  Gateway address:  {config['lan_address']}")
    print(f"  DHCP range:       {config['dhcp_start']} - {config['dhcp_end']}")
    print(f"  DNS servers:      {', '.join(config['dns_servers'])}")
    print(f"  Database path:    {config['database_path']}")
    print(f"  Traffic DB path:  {config['traffic_database_path']}")
    print()

    if not prompt_yes_no("Write this configuration and install systemd units?", default_yes=True):
        print("Installation cancelled; no changes were made.")
        return 2

    if CONFIG_PATH.exists():
        timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        backup_path = CONFIG_PATH.with_name(f"{CONFIG_PATH.name}.bak.{timestamp}")
        shutil.copy2(CONFIG_PATH, backup_path)
        print(f"Backed up previous config to {backup_path}")

    atomic_write_json(CONFIG_PATH, config)
    print(f"Wrote {CONFIG_PATH}")
    return 0


try:
    sys.exit(main())
except (EOFError, KeyboardInterrupt):
    print("\nInstallation cancelled; no further changes were made.", file=sys.stderr)
    sys.exit(130)
PYEOF

KIRA_CONFIG_PATH="$CONFIG_PATH" \
KIRA_DEFAULT_DB="$DATABASE_PATH" \
KIRA_DEFAULT_TRAFFIC_DB="$TRAFFIC_DATABASE_PATH" \
python3 "$PY_HELPER" || rc=$?
rm -f "$PY_HELPER"

if [ "$rc" -eq 2 ]; then
    exit 0
elif [ "$rc" -ne 0 ]; then
    exit "$rc"
fi

# Install systemd unit files.
install -d -m 0755 "$SYSTEMD_DIR"
for unit in $UNITS; do
    install -m 0644 "$GATEWAY_DIR/$unit" "$SYSTEMD_DIR/$unit"
    echo "Installed $SYSTEMD_DIR/$unit"
done

if [ "$IS_SYSTEM_INSTALL" -eq 1 ]; then
    systemctl daemon-reload
    echo "Reloaded systemd units."
fi

# Always run plan before offering to enable anything.
PLAN_SCRIPT="$GATEWAY_DIR/kira-gateway.py"
if [ -f "$EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py" ]; then
    PLAN_SCRIPT="$EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py"
fi

echo
echo "--- KIRA Gateway Plan ---"
if ! python3 "$PLAN_SCRIPT" plan --config "$CONFIG_PATH"; then
    echo "-------------------------" >&2
    die "Plan failed. Nothing has been enabled."
fi
echo "-------------------------"
echo

# Check blockers before offering to enable.
BLOCKERS=0
if [ "$IS_SYSTEM_INSTALL" -eq 1 ] && [ ! -f "$EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py" ]; then
    warn "The installed systemd units reference $EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py, which was not found."
    warn "Copy or place this repository at $EXPECTED_REPO_DIR before enabling the gateway service."
    BLOCKERS=1
fi

if [ -n "$MISSING_PKGS" ]; then
    warn "Required runtime package(s) missing:$MISSING_PKGS"
    BLOCKERS=1
fi

WAN_IFACE=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["wan_interface"])' "$CONFIG_PATH")
if ! python3 - "$WAN_IFACE" <<'PYEOF'
import re, subprocess, sys
wan = sys.argv[1]
result = subprocess.run(["ip", "-4", "route", "show", "default"], text=True, capture_output=True)
matched = result.returncode == 0 and any(
    re.search(rf"(?:^|\s)dev\s+{re.escape(wan)}(?:\s|$)", line)
    for line in result.stdout.splitlines()
)
sys.exit(0 if matched else 1)
PYEOF
then
    warn "No IPv4 default route currently uses WAN interface '$WAN_IFACE'."
    warn "Configure upstream connectivity on '$WAN_IFACE' before enabling kira-gateway.service."
    BLOCKERS=1
fi

print_next_steps() {
    echo
    echo "Nothing has been enabled yet. When ready, run:"
    echo "  sudo systemctl enable --now kira-gateway.service"
    echo "  sudo systemctl status kira-gateway.service kira-dhcp.service"
    echo "  sudo python3 $EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py status --config $CONFIG_PATH"
}

if [ "$IS_SYSTEM_INSTALL" -eq 0 ] || [ "$ENABLE_PROMPT" -eq 0 ] || [ "$BLOCKERS" -eq 1 ] || [ ! -t 0 ]; then
    print_next_steps
    exit 0
fi

echo "Enabling kira-gateway.service will:"
echo "  - assign the configured LAN address to the LAN interface"
echo "  - enable IPv4 forwarding and masquerade LAN traffic out the WAN interface"
echo "  - apply KIRA's nftables tables (default-drop input and forward policies)"
echo "  - start dnsmasq DHCP on the LAN interface and the 1-minute policy sync timer"
echo
printf "Enable and start kira-gateway.service now? [y/N]: "
read -r REPLY || REPLY=""
case "$REPLY" in
    y|Y|yes|YES|Yes)
        systemctl enable --now kira-gateway.service
        echo
        echo "Enabled and started kira-gateway.service."
        echo "Check status with:"
        echo "  sudo systemctl status kira-gateway.service kira-dhcp.service"
        echo "  sudo python3 $EXPECTED_REPO_DIR/deploy/gateway/kira-gateway.py status --config $CONFIG_PATH"
        ;;
    *)
        print_next_steps
        ;;
esac
