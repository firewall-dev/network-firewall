import contextlib
from datetime import datetime
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = ROOT / "deploy" / "gateway"
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import backends
from backends import (
    Backend,
    Capability,
    NftablesBackend,
    render_device_sync,
    render_dhcp,
    render_policy_sync,
    render_rules,
)
from opnsense import OPNsenseBackend, StateStore

spec = importlib.util.spec_from_file_location("kira_gateway", GATEWAY_DIR / "kira-gateway.py")
kira_gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kira_gateway)

GOLDEN_RENDER_RULES_BASIC = """table inet kira {
  set allowed_destinations {
    type ipv4_addr
    flags interval
  }
  set blocked_destinations {
    type ipv4_addr
    flags interval
  }
  counter lan_to_wan { }
  counter blocked_traffic { }
  chain device_counters {
  }
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "enp2s0" udp dport 67 accept
    iifname "enp2s0" ip saddr 192.168.50.0/24 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "enp2s0" ip saddr 192.168.50.0/24 ip daddr @blocked_destinations counter name blocked_traffic drop
    iifname "enp2s0" jump device_counters
    iifname "enp1s0" jump device_counters
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 ip daddr @allowed_destinations counter name lan_to_wan accept
    ct state established,related counter name lan_to_wan accept
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 counter name lan_to_wan accept
  }
}
table ip kira_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "enp1s0" ip saddr 192.168.50.0/24 masquerade
  }
}
"""

GOLDEN_RENDER_RULES_FULL = """delete table inet kira
delete table ip kira_nat
table inet kira {
  set allowed_destinations {
    type ipv4_addr
    flags interval
    elements = { 198.51.100.0/24, 203.0.113.128/25 }
  }
  set blocked_destinations {
    type ipv4_addr
    flags interval
    elements = { 192.0.2.0/24 }
  }
  counter lan_to_wan { }
  counter blocked_traffic { }
  counter device_7_up { }
  counter device_7_down { }
  counter device_12_up { }
  counter device_12_down { }
  chain device_counters {
    iifname "enp2s0" ip saddr 192.168.50.100 counter name device_7_up
    iifname "enp2s0" ip saddr 192.168.50.101 counter name device_12_up
    iifname "enp1s0" ip daddr 192.168.50.100 ct state established,related counter name device_7_down
    iifname "enp1s0" ip daddr 192.168.50.101 ct state established,related counter name device_12_down
  }
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "enp2s0" udp dport 67 accept
    iifname "enp2s0" ip saddr 192.168.50.0/24 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "enp2s0" ip saddr 192.168.50.0/24 ip daddr @blocked_destinations counter name blocked_traffic drop
    iifname "enp2s0" jump device_counters
    iifname "enp1s0" jump device_counters
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 ip daddr @allowed_destinations counter name lan_to_wan accept
    ct state established,related counter name lan_to_wan accept
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 counter name lan_to_wan accept
  }
}
table ip kira_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "enp1s0" ip saddr 192.168.50.0/24 masquerade
  }
}
"""

GOLDEN_RENDER_POLICY_SYNC = """flush set inet kira allowed_destinations
flush set inet kira blocked_destinations
add element inet kira allowed_destinations { 198.51.100.0/24, 203.0.113.128/25 }
add element inet kira blocked_destinations { 192.0.2.0/24 }
"""

GOLDEN_RENDER_DHCP = """interface=enp2s0
bind-interfaces
port=0
dhcp-authoritative
dhcp-range=192.168.50.100,192.168.50.200,255.255.255.0,12h
dhcp-option=option:router,192.168.50.1
dhcp-option=option:dns-server,1.1.1.1,9.9.9.9
dhcp-leasefile=/var/lib/misc/kira-dnsmasq.leases
dhcp-host=aa:bb:cc:dd:ee:ff,192.168.50.100
dhcp-host=11:22:33:44:55:66,192.168.50.101
"""

GOLDEN_RENDER_DEVICE_SYNC = """flush chain inet kira device_counters
delete counter inet kira device_9_up
delete counter inet kira device_9_down
add counter inet kira device_12_up
add counter inet kira device_12_down
add rule inet kira device_counters iifname "enp2s0" ip saddr 192.168.50.100 counter name device_7_up
add rule inet kira device_counters iifname "enp1s0" ip daddr 192.168.50.100 ct state established,related counter name device_7_down
add rule inet kira device_counters iifname "enp2s0" ip saddr 192.168.50.101 counter name device_12_up
add rule inet kira device_counters iifname "enp1s0" ip daddr 192.168.50.101 ct state established,related counter name device_12_down
"""

GOLDEN_CLI_PLAN = """# nftables rules
table inet kira {
  set allowed_destinations {
    type ipv4_addr
    flags interval
    elements = { 198.51.100.0/24, 203.0.113.128/25 }
  }
  set blocked_destinations {
    type ipv4_addr
    flags interval
    elements = { 192.0.2.0/24 }
  }
  counter lan_to_wan { }
  counter blocked_traffic { }
  chain device_counters {
  }
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "enp2s0" udp dport 67 accept
    iifname "enp2s0" ip saddr 192.168.50.0/24 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "enp2s0" ip saddr 192.168.50.0/24 ip daddr @blocked_destinations counter name blocked_traffic drop
    iifname "enp2s0" jump device_counters
    iifname "enp1s0" jump device_counters
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 ip daddr @allowed_destinations counter name lan_to_wan accept
    ct state established,related counter name lan_to_wan accept
    iifname "enp2s0" oifname "enp1s0" ip saddr 192.168.50.0/24 counter name lan_to_wan accept
  }
}
table ip kira_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "enp1s0" ip saddr 192.168.50.0/24 masquerade
  }
}

# dnsmasq DHCP configuration
interface=enp2s0
bind-interfaces
port=0
dhcp-authoritative
dhcp-range=192.168.50.100,192.168.50.200,255.255.255.0,12h
dhcp-option=option:router,192.168.50.1
dhcp-option=option:dns-server,1.1.1.1,9.9.9.9
dhcp-leasefile=/var/lib/misc/kira-dnsmasq.leases
"""

POLICY_RULES = [
    {"rule_type": "ip", "target": "198.51.100.0/24", "action": "allow"},
    {"rule_type": "ip", "target": "203.0.113.128/25", "action": "allow"},
    {"rule_type": "ip", "target": "192.0.2.0/24", "action": "block"},
    {"rule_type": "domain", "target": "example.com", "action": "block"},
]
FIXED_NOW = datetime(2026, 1, 5, 12, 0)


def load_example_config():
    return kira_gateway.load_config(GATEWAY_DIR / "gateway.example.json")


class BackendInterfaceTests(unittest.TestCase):
    def test_backend_interface_and_nftables_methods(self):
        self.assertEqual(
            set(Backend.__abstractmethods__),
            {"apply_policy", "get_status", "list_leases", "plan", "capabilities"},
        )
        self.assertTrue(issubclass(NftablesBackend, Backend))
        self.assertTrue(issubclass(OPNsenseBackend, Backend))
        backend = NftablesBackend(load_example_config())
        for method in ("apply_policy", "get_status", "list_leases", "plan", "capabilities"):
            self.assertTrue(callable(getattr(backend, method)))


class BackendCapabilityTests(unittest.TestCase):
    def test_capability_enum_values(self):
        self.assertEqual(
            {capability.value for capability in Capability},
            {"enforce_ip_rules", "dhcp_reservations", "traffic_counters", "routing_nat"},
        )

    def test_capability_enum_supports_snake_case_names(self):
        self.assertIs(Capability.enforce_ip_rules, Capability.ENFORCE_IP_RULES)
        self.assertIs(Capability.dhcp_reservations, Capability.DHCP_RESERVATIONS)
        self.assertIs(Capability.traffic_counters, Capability.TRAFFIC_COUNTERS)
        self.assertIs(Capability.routing_nat, Capability.ROUTING_NAT)

    def test_backend_requires_capabilities(self):
        class Incomplete(Backend):
            def apply_policy(self, rules, now):
                pass

            def get_status(self, rules, now):
                pass

            def list_leases(self):
                pass

            def plan(self, rules, now):
                pass

        with self.assertRaises(TypeError):
            Incomplete()

    def test_nftables_backend_declares_all_capabilities(self):
        backend = NftablesBackend(load_example_config())
        self.assertEqual(
            backend.capabilities(),
            {
                Capability.ENFORCE_IP_RULES,
                Capability.DHCP_RESERVATIONS,
                Capability.TRAFFIC_COUNTERS,
                Capability.ROUTING_NAT,
            },
        )

    def test_opnsense_backend_declares_only_ip_rule_enforcement(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = OPNsenseBackend(
                object(),
                StateStore(Path(directory) / "state.json", "https://opnsense.local"),
                {},
            )
            self.assertEqual(backend.capabilities(), {Capability.ENFORCE_IP_RULES})


class NftablesGoldenOutputTests(unittest.TestCase):
    def setUp(self):
        self.config = load_example_config()
        self.backend = NftablesBackend(self.config)

    def test_generated_nftables_and_dhcp_output_is_unchanged(self):
        policies = {
            "allow": [ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("203.0.113.128/25")],
            "block": [ipaddress.ip_network("192.0.2.0/24")],
        }
        devices = [
            {"id": 7, "name": "Laptop", "address": "192.168.50.100", "mac": "aa:bb:cc:dd:ee:ff", "profile": "Home"},
            {"id": 12, "name": "Phone", "address": "192.168.50.101", "mac": "11:22:33:44:55:66", "profile": "Kids"},
        ]
        reservations = [
            ("aa:bb:cc:dd:ee:ff", ipaddress.ip_address("192.168.50.100")),
            ("11:22:33:44:55:66", ipaddress.ip_address("192.168.50.101")),
        ]
        previous_devices = [
            {"id": 7, "address": "192.168.50.100"},
            {"id": 9, "address": "192.168.50.109"},
        ]
        self.assertEqual(render_rules(self.config), GOLDEN_RENDER_RULES_BASIC)
        self.assertEqual(render_rules(self.config, ("inet", "nat"), policies, devices), GOLDEN_RENDER_RULES_FULL)
        self.assertEqual(render_policy_sync(policies), GOLDEN_RENDER_POLICY_SYNC)
        self.assertEqual(render_dhcp(self.config, reservations), GOLDEN_RENDER_DHCP)
        self.assertEqual(render_device_sync(previous_devices, devices, self.config), GOLDEN_RENDER_DEVICE_SYNC)
        self.assertEqual(render_rules(self.config, policies={"allow": [], "block": []}), GOLDEN_RENDER_RULES_BASIC)

    def test_backend_plan_matches_previous_plan_output(self):
        self.assertEqual(self.backend.plan(POLICY_RULES, FIXED_NOW), GOLDEN_CLI_PLAN)

    def test_cli_plan_output_is_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policy.json").write_text(json.dumps({"rules": POLICY_RULES}), encoding="utf-8")
            config = {
                "wan_interface": "enp1s0",
                "lan_interface": "enp2s0",
                "lan_cidr": "192.168.50.0/24",
                "lan_address": "192.168.50.1",
                "dhcp_start": "192.168.50.100",
                "dhcp_end": "192.168.50.200",
                "dns_servers": ["1.1.1.1", "9.9.9.9"],
                "database_path": str(root / "kira.sqlite3"),
                "traffic_database_path": str(root / "traffic.sqlite3"),
                "policy_source": {"type": "json", "path": str(root / "policy.json")},
                "status_path": str(root / "status.json"),
            }
            config_path = root / "gateway.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            output = io.StringIO()
            with patch.object(sys, "argv", ["kira-gateway.py", "plan", "--config", str(config_path)]):
                with contextlib.redirect_stdout(output):
                    self.assertEqual(kira_gateway.main(), 0)
            self.assertEqual(output.getvalue(), GOLDEN_CLI_PLAN)


class PolicyInputTests(unittest.TestCase):
    def test_backend_evaluates_passed_rules_at_passed_timestamp_without_reading_policy(self):
        config = load_example_config()
        backend = NftablesBackend(config)
        scheduled = [{
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "08:00", "end_time": "09:00",
        }]
        with patch.object(kira_gateway, "policy_snapshot", side_effect=AssertionError("policy read")), \
                patch.object(kira_gateway, "active_ip_policies", side_effect=AssertionError("sqlite read")), \
                patch("sqlite3.connect", side_effect=AssertionError("sqlite read")):
            active_plan = backend.plan(scheduled, datetime(2026, 1, 5, 8, 30))
            inactive_plan = backend.plan(scheduled, datetime(2026, 1, 5, 9, 0))
        self.assertIn("203.0.113.0/24", active_plan)
        self.assertNotIn("203.0.113.0/24", inactive_plan)

    def test_backend_accepts_normalized_rule_tuples(self):
        backend = NftablesBackend(load_example_config())
        normalized = [("ip", "203.0.113.0/24", "block", "note", 0, "", "", "")]
        self.assertIn("203.0.113.0/24", backend.plan(normalized, FIXED_NOW))

    def test_get_status_uses_passed_policy_and_devices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = load_example_config()
            config["status_path"] = root / "status.json"
            config["traffic_database_path"] = root / "traffic.sqlite3"
            backend = NftablesBackend(config, session_file=root / "session")
            devices = [{"id": 7, "name": "Laptop", "address": "192.168.50.100", "mac": "aa:bb:cc:dd:ee:ff", "profile": "Home"}]
            rules = [{
                "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
                "schedule_enabled": True, "schedule_days": ["mon"],
                "start_time": "08:00", "end_time": "09:00",
            }]

            def fake_run(args, *positional, **kwargs):
                if args[0] == "ip":
                    return subprocess.CompletedProcess(args, 0, "default via 192.168.50.254 dev enp1s0 proto static\n", "")
                if args[0] == "sysctl":
                    return subprocess.CompletedProcess(args, 0, "1\n", "")
                if args[0] == "systemctl":
                    return subprocess.CompletedProcess(args, 0, "active\n", "")
                if args[:2] == ["nft", "list"] and "counters" in args:
                    return subprocess.CompletedProcess(
                        args, 0,
                        "table inet kira {\n"
                        " counter lan_to_wan { packets 10 bytes 1000 }\n"
                        " counter blocked_traffic { packets 2 bytes 200 }\n"
                        " counter device_7_up { packets 3 bytes 300 }\n"
                        "}\n", "",
                    )
                if args[:2] == ["nft", "list"] and "table" in args:
                    return subprocess.CompletedProcess(args, 0, "", "")
                raise AssertionError(f"unexpected command: {args}")

            with patch.object(backends.sys, "platform", "linux"), \
                    patch.object(backends.shutil, "which", side_effect=lambda name: name), \
                    patch.object(backends.subprocess, "run", side_effect=fake_run), \
                    patch.object(kira_gateway, "active_ip_policies", side_effect=AssertionError("sqlite read")):
                active = backend.get_status(rules, datetime(2026, 1, 5, 8, 30), devices)
                inactive = backend.get_status(rules, datetime(2026, 1, 5, 9, 0), devices)
            self.assertEqual(active["active_ip_block_rules"], 1)
            self.assertEqual(inactive["active_ip_block_rules"], 0)
            self.assertTrue(active["active"])
            self.assertEqual(active["devices"][0]["id"], 7)
            self.assertEqual(active["devices"][0]["upload"], {"packets": 3, "bytes": 300})
            self.assertEqual(active["forwarded"], {"packets": 10, "bytes": 1000})

    def test_apply_policy_uses_passed_rules_without_reading_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = load_example_config()
            config["status_path"] = root / "status.json"
            del config["traffic_database_path"]
            backend = NftablesBackend(
                config,
                dnsmasq_config=root / "dnsmasq.conf",
                session_file=root / "session-id",
            )
            devices = [{"id": 7, "name": "Laptop", "address": "192.168.50.100", "mac": "aa:bb:cc:dd:ee:ff", "profile": "Home"}]
            rules = [
                {"rule_type": "ip", "target": "203.0.113.0/24", "action": "block"},
                {
                    "rule_type": "ip", "target": "198.51.100.0/24", "action": "allow",
                    "schedule_enabled": True, "schedule_days": ["mon"],
                    "start_time": "08:00", "end_time": "09:00",
                },
            ]
            calls = []

            def fake_command(args, input_text=None):
                calls.append((args, input_text))
                stdout = "default via 192.168.50.254 dev enp1s0\n" if "route" in args else ""
                return subprocess.CompletedProcess(args, 0, stdout, "")

            def fake_run(args, *positional, **kwargs):
                if args[0] == "nft" and args[1:2] == ["list"] and "table" in args:
                    return subprocess.CompletedProcess(args, 1, "", "")
                if args[0] == "ip":
                    return subprocess.CompletedProcess(args, 0, "default via 192.168.50.254 dev enp1s0\n", "")
                if args[0] == "sysctl":
                    return subprocess.CompletedProcess(args, 0, "1\n", "")
                if args[0] == "systemctl":
                    return subprocess.CompletedProcess(args, 0, "active\n", "")
                if args[0] == "nft" and "counters" in args:
                    return subprocess.CompletedProcess(args, 0, "", "")
                raise AssertionError(f"unexpected command: {args}")

            with patch.object(backends, "require_root_linux", lambda: None), \
                    patch.object(backends.sys, "platform", "linux"), \
                    patch.object(backends.shutil, "which", side_effect=lambda name: name), \
                    patch.object(backends, "command", side_effect=fake_command), \
                    patch.object(backends.subprocess, "run", side_effect=fake_run), \
                    patch("sqlite3.connect", side_effect=AssertionError("sqlite read")):
                backend.apply_policy(rules, datetime(2026, 1, 5, 8, 30), devices)
            applied = [input_text for args, input_text in calls if args[:2] == ["nft", "-f"] or args[:3] == ["nft", "-c", "-f"]]
            self.assertTrue(any("203.0.113.0/24" in script for script in applied if script))
            self.assertTrue(any("198.51.100.0/24" in script for script in applied if script))
            self.assertIn("dhcp-host=aa:bb:cc:dd:ee:ff,192.168.50.100", (root / "dnsmasq.conf").read_text(encoding="utf-8"))
            self.assertTrue((root / "status.json").is_file())

    def test_list_leases_reads_backend_lease_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lease_file = root / "leases"
            lease_file.write_text(
                "0 aa:bb:cc:dd:ee:ff 192.168.50.100 laptop *\n"
                "1 11:22:33:44:55:66 192.168.50.101 expired *\n"
                "not a lease\n",
                encoding="utf-8",
            )
            backend = NftablesBackend(load_example_config(), lease_file=lease_file)
            self.assertEqual(backend.list_leases(), [{
                "address": "192.168.50.100",
                "mac": "aa:bb:cc:dd:ee:ff",
                "hostname": "laptop",
                "expires_at": "Static",
            }])
            backend.lease_file = root / "missing"
            self.assertEqual(backend.list_leases(), [])


class FakeControlPlaneResponse:
    def __init__(self, status=200, payload=b"{}"):
        self.status = status
        self._payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self, size=-1):
        if size is None or size < 0:
            return self._payload
        return self._payload[:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ControlPlaneTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.calls = []

    def tearDown(self):
        self.tempdir.cleanup()

    def write_config(self, data):
        path = self.root / "gateway.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def base_config(self):
        return {
            "backend": "nftables",
            "wan_interface": "enp1s0",
            "lan_interface": "enp2s0",
            "lan_cidr": "192.168.50.0/24",
            "lan_address": "192.168.50.1",
            "dhcp_start": "192.168.50.100",
            "dhcp_end": "192.168.50.200",
            "dns_servers": ["1.1.1.1", "9.9.9.9"],
            "database_path": str(self.root / "kira.sqlite3"),
        }

    def opener(self, request, timeout=None):
        self.calls.append({
            "url": request.get_full_url(),
            "method": request.get_method(),
            "headers": dict(request.header_items()),
            "body": json.loads(request.data) if request.data else None,
        })
        return FakeControlPlaneResponse(200, {"ok": True})

    def test_control_plane_inline_url_and_token(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765", "token": "secret-token"}
        loaded = kira_gateway.load_config(self.write_config(config))
        self.assertEqual(loaded["control_plane"]["url"], "http://127.0.0.1:8765")
        self.assertEqual(loaded["control_plane"]["token"], "secret-token")

    def test_control_plane_token_from_env(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765", "token_env": "KIRA_CONTROL_PLANE_TOKEN"}
        with patch.dict("os.environ", {"KIRA_CONTROL_PLANE_TOKEN": "env-token"}, clear=False):
            loaded = kira_gateway.load_config(self.write_config(config))
        self.assertEqual(loaded["control_plane"]["token"], "env-token")

    def test_control_plane_token_from_file(self):
        token_file = self.root / "token.txt"
        token_file.write_text("file-token\n", encoding="utf-8")
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765", "token_file": str(token_file)}
        loaded = kira_gateway.load_config(self.write_config(config))
        self.assertEqual(loaded["control_plane"]["token"], "file-token")

    def test_control_plane_url_only_no_token(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765"}
        loaded = kira_gateway.load_config(self.write_config(config))
        self.assertEqual(loaded["control_plane"]["url"], "http://127.0.0.1:8765")
        self.assertNotIn("token", loaded["control_plane"])

    def test_control_plane_section_absent(self):
        loaded = kira_gateway.load_config(self.write_config(self.base_config()))
        self.assertIsNone(loaded["control_plane"])

    def test_control_plane_invalid_remote_http_url(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://example.com/control"}
        with self.assertRaises(ValueError):
            kira_gateway.load_config(self.write_config(config))

    def test_control_plane_token_and_token_env_rejected(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765", "token": "x", "token_env": "KIRA_CONTROL_PLANE_TOKEN"}
        with self.assertRaises(ValueError):
            kira_gateway.load_config(self.write_config(config))

    def test_load_or_create_agent_id_is_stable(self):
        path = self.root / "agent-id"
        first = kira_gateway.load_or_create_agent_id(path)
        second = kira_gateway.load_or_create_agent_id(path)
        self.assertEqual(first, second)
        self.assertTrue(path.is_file())
        self.assertEqual(path.read_text(encoding="utf-8").strip(), first)

    def test_control_plane_register_not_configured(self):
        kira_gateway.control_plane_register({}, "agent-1", "nftables", ["routing_nat"])
        self.assertEqual(self.calls, [])

    def test_control_plane_register_posts_payload_and_auth(self):
        config = {"control_plane": {"url": "http://127.0.0.1:8765", "token": "tok"}}
        with patch.object(kira_gateway, "urlopen", side_effect=self.opener):
            kira_gateway.control_plane_register(config, "agent-1", "nftables", ["routing_nat", "dhcp_reservations"])
        self.assertEqual(len(self.calls), 1)
        call = self.calls[0]
        self.assertEqual(call["url"], "http://127.0.0.1:8765/api/agents/register")
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["headers"]["Authorization"], "Bearer tok")
        self.assertEqual(call["body"]["id"], "agent-1")
        self.assertEqual(call["body"]["backend_type"], "nftables")
        self.assertEqual(call["body"]["capabilities"], ["dhcp_reservations", "routing_nat"])

    def test_control_plane_push_status_posts_to_agent_status(self):
        config = {"control_plane": {"url": "http://127.0.0.1:8765"}}
        with patch.object(kira_gateway, "urlopen", side_effect=self.opener):
            kira_gateway.control_plane_push_status(config, "agent-1", {"available": True})
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["url"], "http://127.0.0.1:8765/api/agents/agent-1/status")
        self.assertEqual(self.calls[0]["body"], {"available": True})

    def test_control_plane_unreachable_logs_warning(self):
        config = {"control_plane": {"url": "http://127.0.0.1:8765"}}

        def boom(request, timeout=None):
            raise URLError("connection refused")

        with patch.object(kira_gateway, "urlopen", side_effect=boom), \
                self.assertLogs("kira.gateway.control_plane", level="WARNING") as logs:
            kira_gateway.control_plane_register(config, "agent-1", "nftables", ["routing_nat"])
        self.assertTrue(any("Control plane request failed" in message for message in logs.output))

    def test_main_sync_registers_and_pushes_status(self):
        config = self.base_config()
        config["control_plane"] = {"url": "http://127.0.0.1:8765", "token": "tok"}
        config["status_path"] = str(self.root / "status.json")
        config_path = self.write_config(config)

        with patch.object(kira_gateway, "urlopen", side_effect=self.opener), \
                patch.object(kira_gateway, "load_or_create_agent_id", return_value="test-agent-id"), \
                patch.object(kira_gateway, "sync_policy", return_value={"allow": [], "block": []}), \
                patch.object(kira_gateway, "gateway_status", return_value={"backend": "nftables", "available": True, "active": True}):
            output = io.StringIO()
            with patch.object(sys, "argv", ["kira-gateway.py", "sync", "--config", str(config_path)]):
                with contextlib.redirect_stdout(output):
                    self.assertEqual(kira_gateway.main(), 0)

        urls = [call["url"] for call in self.calls]
        self.assertIn("http://127.0.0.1:8765/api/agents/register", urls)
        self.assertIn("http://127.0.0.1:8765/api/agents/test-agent-id/status", urls)
        register_body = next(call["body"] for call in self.calls if "/register" in call["url"])
        self.assertEqual(register_body["id"], "test-agent-id")
        self.assertEqual(register_body["backend_type"], "nftables")
        status_body = next(call["body"] for call in self.calls if "/status" in call["url"])
        self.assertEqual(status_body, {"backend": "nftables", "available": True, "active": True})
        self.assertEqual(self.calls[0]["headers"]["Authorization"], "Bearer tok")

    def test_main_sync_without_control_plane_does_not_contact_it(self):
        config = self.base_config()
        config["status_path"] = str(self.root / "status.json")
        config_path = self.write_config(config)

        with patch.object(kira_gateway, "urlopen", side_effect=self.opener), \
                patch.object(kira_gateway, "sync_policy", return_value={"allow": [], "block": []}) as sync_mock:
            output = io.StringIO()
            with patch.object(sys, "argv", ["kira-gateway.py", "sync", "--config", str(config_path)]):
                with contextlib.redirect_stdout(output):
                    self.assertEqual(kira_gateway.main(), 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(sync_mock.call_args.kwargs, {})

    def test_fetch_assignment_caches_and_redacts_token_from_logs(self):
        cache_path = self.root / "assignment.json"
        config = {
            "control_plane": {
                "url": "http://127.0.0.1:8765",
                "token": "super-secret-token",
                "assignment_path": str(cache_path),
            }
        }

        def assignment_opener(request, timeout=None):
            self.calls.append({
                "url": request.get_full_url(),
                "method": request.get_method(),
                "headers": dict(request.header_items()),
            })
            return FakeControlPlaneResponse(200, {
                "agent_id": "agent-1",
                "owned": ["dhcp_reservations:192.168.50.0/24", "routing_nat"],
                "released": ["traffic_counters"],
                "conflicts": ["traffic_counters"],
            })

        with patch.object(kira_gateway, "urlopen", side_effect=assignment_opener):
            assignment = kira_gateway.fetch_agent_assignment(config, "agent-1")

        self.assertEqual(assignment["source"], "control_plane")
        self.assertFalse(assignment["fetch_failed"])
        # enforce_ip_rules is always forced into owned.
        self.assertEqual(assignment["owned"], ["dhcp_reservations", "enforce_ip_rules", "routing_nat"])
        self.assertEqual(assignment["released"], ["traffic_counters"])
        self.assertEqual(assignment["conflicts"], ["traffic_counters"])
        self.assertEqual(self.calls[0]["method"], "GET")
        self.assertEqual(self.calls[0]["url"], "http://127.0.0.1:8765/api/agents/agent-1/assignment")
        self.assertEqual(self.calls[0]["headers"]["Authorization"], "Bearer super-secret-token")

        cached_text = cache_path.read_text(encoding="utf-8")
        self.assertNotIn("super-secret-token", cached_text)
        cached = json.loads(cached_text)
        self.assertEqual(cached["owned"], ["dhcp_reservations", "enforce_ip_rules", "routing_nat"])

        # Control plane down with echoed token in error -> uses cache and never logs token.
        def failing_opener(request, timeout=None):
            raise URLError("boom super-secret-token")

        with patch.object(kira_gateway, "urlopen", side_effect=failing_opener), \
                self.assertLogs("kira.gateway.control_plane", level="WARNING") as logs:
            fallback = kira_gateway.fetch_agent_assignment(config, "agent-1")

        self.assertEqual(fallback["source"], "cache")
        self.assertTrue(fallback["fetch_failed"])
        self.assertEqual(fallback["owned"], ["dhcp_reservations", "enforce_ip_rules", "routing_nat"])
        combined_logs = "\n".join(logs.output)
        self.assertNotIn("super-secret-token", combined_logs)
        self.assertIn("[redacted]", combined_logs)

    def test_fetch_assignment_without_cache_falls_back_to_none(self):
        cache_path = self.root / "missing-assignment.json"
        config = {
            "control_plane": {
                "url": "http://127.0.0.1:8765",
                "assignment_path": str(cache_path),
            }
        }
        with patch.object(kira_gateway, "urlopen", side_effect=URLError("down")), \
                self.assertLogs("kira.gateway.control_plane", level="WARNING"):
            assignment = kira_gateway.fetch_agent_assignment(config, "agent-1")
        self.assertIsNone(assignment)
        self.assertFalse(cache_path.exists())

    def test_main_sync_registers_clean_capability_names_and_passes_assignment(self):
        cache_path = self.root / "assignment.json"
        config = self.base_config()
        config["control_plane"] = {
            "url": "http://127.0.0.1:8765",
            "token": "tok",
            "assignment_path": str(cache_path),
        }
        config["status_path"] = str(self.root / "status.json")
        config_path = self.write_config(config)

        def cp_opener(request, timeout=None):
            self.calls.append({
                "url": request.get_full_url(),
                "method": request.get_method(),
                "body": json.loads(request.data) if request.data else None,
            })
            if request.get_full_url().endswith("/assignment"):
                return FakeControlPlaneResponse(200, {
                    "owned": ["enforce_ip_rules", "routing_nat"],
                    "released": ["dhcp_reservations", "traffic_counters"],
                    "conflicts": [],
                })
            return FakeControlPlaneResponse(200, {"ok": True})

        with patch.object(kira_gateway, "urlopen", side_effect=cp_opener), \
                patch.object(kira_gateway, "load_or_create_agent_id", return_value="agent-xyz"), \
                patch.object(kira_gateway, "sync_policy", return_value={"allow": [], "block": []}) as sync_mock, \
                patch.object(kira_gateway, "gateway_status", return_value={"backend": "nftables", "available": True, "active": True}):
            with patch.object(sys, "argv", ["kira-gateway.py", "sync", "--config", str(config_path)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(kira_gateway.main(), 0)

        register_body = next(c["body"] for c in self.calls if c["url"].endswith("/register"))
        self.assertEqual(register_body["capabilities"], [
            "dhcp_reservations",
            "enforce_ip_rules",
            "routing_nat",
            "traffic_counters",
        ])
        self.assertEqual(sync_mock.call_args.kwargs["assignment"]["owned"], ["enforce_ip_rules", "routing_nat"])
        self.assertTrue(cache_path.is_file())

    def test_sync_releases_dhcp_counters_and_routing_safely(self):
        config = load_example_config()
        dnsmasq_conf = self.root / "dnsmasq.conf"
        status_file = self.root / "status.json"
        traffic_db = self.root / "traffic.sqlite3"
        config["traffic_database_path"] = traffic_db
        config["status_path"] = status_file
        backend = NftablesBackend(config, dnsmasq_config=dnsmasq_conf, status_file=status_file)
        # Seed previous state with a reservation and one tracked device counter.
        devices = [{"id": 5, "name": "Laptop", "address": "192.168.50.100", "mac": "aa:bb:cc:dd:ee:ff", "profile": "Home"}]
        dnsmasq_conf.write_text(backends.render_dhcp(config, [("aa:bb:cc:dd:ee:ff", "192.168.50.100")]), encoding="utf-8")
        status_file.write_text(json.dumps({"devices": devices}), encoding="utf-8")
        rules = [{"rule_type": "ip", "target": "203.0.113.0/24", "action": "block", "schedule_enabled": False}]

        cmd_calls = []
        run_calls = []

        def fake_command(args, input_text=None):
            cmd_calls.append((args, input_text))
            return subprocess.CompletedProcess(args, 0, "", "")

        def fake_run(args, **kwargs):
            run_calls.append(args)
            if args[:3] == ["nft", "list", "table"] and args[3:] == ["ip", "kira_nat"]:
                return subprocess.CompletedProcess(args, 0, "table ip kira_nat {}", "")
            if args[:3] == ["systemctl", "is-active", "--quiet"]:
                return subprocess.CompletedProcess(args, 0, "", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        # Case A: fetch_failed=True -> MUST NOT tear down routing_nat even if not in owned.
        with patch.object(backends.sys, "platform", "linux"), \
                patch.object(backends.os, "geteuid", return_value=0), \
                patch.object(backends.shutil, "which", side_effect=lambda name: name), \
                patch.object(backends, "command", side_effect=fake_command), \
                patch.object(backends.subprocess, "run", side_effect=fake_run), \
                patch.object(backend, "write_status") as write_status_mock, \
                self.assertLogs("kira.gateway.nftables", level="INFO") as logs_a:
            # Omit enforce_ip_rules explicitly to prove it always runs.
            backend.sync_policy(rules, datetime(2026, 1, 5, 10, 0), devices, owned_capabilities=[], fetch_failed=True)

        self.assertTrue(any("203.0.113.0/24" in (text or "") for args, text in cmd_calls if args == ["nft", "-f", "-"]))
        self.assertFalse(any(args[:3] == ["nft", "delete", "table"] for args in run_calls))
        self.assertFalse(any(args[:2] == ["sysctl", "-w"] for args, _text in cmd_calls))
        # DHCP reservations stripped and traffic counters flushed.
        self.assertNotIn("dhcp-host=", dnsmasq_conf.read_text(encoding="utf-8"))
        self.assertTrue(any("flush chain inet kira device_counters" in (text or "") for args, text in cmd_calls if args == ["nft", "-f", "-"]))
        self.assertTrue(any("delete counter inet kira device_5_up" in (text or "") for args, text in cmd_calls if args == ["nft", "-f", "-"]))
        self.assertEqual(write_status_mock.call_args.kwargs["record_traffic_history"], False)
        self.assertTrue(any("Skipping routing_nat release because control plane fetch failed" in m for m in logs_a.output))
        self.assertTrue(any("Released dhcp_reservations capability" in m for m in logs_a.output))
        self.assertTrue(any("Released traffic_counters capability" in m for m in logs_a.output))

        # Case B: explicit assignment (fetch_failed=False) without routing_nat -> releases kira_nat and disables forwarding.
        cmd_calls.clear()
        run_calls.clear()
        with patch.object(backends.sys, "platform", "linux"), \
                patch.object(backends.os, "geteuid", return_value=0), \
                patch.object(backends.shutil, "which", side_effect=lambda name: name), \
                patch.object(backends, "command", side_effect=fake_command), \
                patch.object(backends.subprocess, "run", side_effect=fake_run), \
                patch.object(backend, "write_status"), \
                self.assertLogs("kira.gateway.nftables", level="INFO") as logs_b:
            backend.sync_policy(rules, datetime(2026, 1, 5, 10, 0), devices, owned_capabilities=["enforce_ip_rules"], fetch_failed=False)

        self.assertTrue(any(args == ["nft", "delete", "table", "ip", "kira_nat"] for args in run_calls))
        self.assertTrue(any(args == ["sysctl", "-w", "net.ipv4.ip_forward=0"] for args, _text in cmd_calls))
        self.assertFalse(any(args == ["nft", "delete", "table", "inet", "kira"] for args in run_calls))
        self.assertTrue(any("Released routing_nat capability" in m for m in logs_b.output))


if __name__ == "__main__":
    unittest.main()
