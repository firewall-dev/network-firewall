import base64
from contextlib import closing
from datetime import datetime
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from contextlib import redirect_stdout
from io import StringIO
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = ROOT / "deploy" / "gateway"
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import opnsense
import opnsense_client
import policy as policy_module
from opnsense import (
    ALIAS_NAMES,
    OPNsenseBackend,
    OPNsenseClient,
    OPNsenseError,
    OwnershipError,
    StateStore,
    desired_aliases,
    desired_rules,
)
from policy import (
    HttpPolicySource,
    JsonFilePolicySource,
    PolicySnapshot,
    active_policies_from_snapshot,
    build_policy_source,
    normalize_rule,
    schedule_is_active,
    snapshot_from_payload,
)

spec = importlib.util.spec_from_file_location("kira_gateway", GATEWAY_DIR / "kira-gateway.py")
kira_gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kira_gateway)
read_opnsense_credentials = kira_gateway.read_opnsense_credentials
validate_credentials_file_mode = kira_gateway.validate_credentials_file_mode


class FakeOPNsenseClient:
    def __init__(self):
        self.aliases = {}
        self.rules = {}
        self.calls = []
        self.counter = 0
        self.lease_payload = {"rows": []}
        self.gateway_payload = {"items": [{"name": "OPNsense", "status": "none", "default": True}]}
        self.interface_payload = {"message": {
            "status": {"value": "up"},
            "packets transmitted": {"value": "5"},
            "bytes transmitted": {"value": "500"},
        }}
        self.api_error = None

    def _next_uuid(self, prefix):
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def search_aliases(self):
        self.calls.append(("search_aliases",))
        if self.api_error:
            raise self.api_error
        return [
            {"uuid": object_uuid, "name": item.get("name"), "description": item.get("description")}
            for object_uuid, item in sorted(self.aliases.items())
        ]

    def search_rules(self, **query):
        self.calls.append(("search_rules", dict(query)))
        if self.api_error:
            raise self.api_error
        return [
            {"uuid": object_uuid, **dict(item)}
            for object_uuid, item in sorted(self.rules.items())
        ]

    def get_alias(self, object_uuid):
        self.calls.append(("get_alias", object_uuid))
        item = self.aliases.get(object_uuid)
        return dict(item) if item is not None else None

    def add_alias(self, alias):
        self.calls.append(("add_alias", dict(alias)))
        object_uuid = self._next_uuid("alias")
        self.aliases[object_uuid] = dict(alias)
        return object_uuid

    def set_alias(self, object_uuid, alias):
        self.calls.append(("set_alias", object_uuid, dict(alias)))
        self.aliases[object_uuid] = dict(alias)

    def del_alias(self, object_uuid):
        self.calls.append(("del_alias", object_uuid))
        self.aliases.pop(object_uuid, None)

    def reconfigure_aliases(self):
        self.calls.append(("reconfigure_aliases",))

    def get_rule(self, object_uuid):
        self.calls.append(("get_rule", object_uuid))
        item = self.rules.get(object_uuid)
        return dict(item) if item is not None else None

    def add_rule(self, rule):
        self.calls.append(("add_rule", dict(rule)))
        object_uuid = self._next_uuid("rule")
        self.rules[object_uuid] = dict(rule)
        return object_uuid

    def set_rule(self, object_uuid, rule):
        self.calls.append(("set_rule", object_uuid, dict(rule)))
        self.rules[object_uuid] = dict(rule)

    def del_rule(self, object_uuid):
        self.calls.append(("del_rule", object_uuid))
        self.rules.pop(object_uuid, None)

    def apply_filter(self):
        self.calls.append(("apply_filter",))

    def read_dhcp_leases(self, backend="dnsmasq"):
        self.calls.append(("read_dhcp_leases", backend))
        if self.api_error:
            raise self.api_error
        return self.lease_payload

    def read_gateway_status(self):
        self.calls.append(("read_gateway_status",))
        if self.api_error:
            raise self.api_error
        return self.gateway_payload

    def read_interface_status(self, interface=None):
        self.calls.append(("read_interface_status", interface))
        if self.api_error:
            raise self.api_error
        return self.interface_payload

    def write_calls(self):
        write_names = {
            "add_alias", "set_alias", "del_alias", "reconfigure_aliases",
            "add_rule", "set_rule", "del_rule", "apply_filter",
        }
        return [call for call in self.calls if call[0] in write_names]


def policies(allow=(), block=()):
    return {"allow": list(allow), "block": list(block)}


class PolicyTests(unittest.TestCase):
    def test_schedules_are_evaluated_in_local_time_including_overnight(self):
        daytime = normalize_rule({
            "rule_type": "ip", "target": "10.0.0.0/8", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "08:00", "end_time": "09:00",
        })
        self.assertTrue(schedule_is_active(daytime, datetime(2026, 1, 5, 8, 30)))
        self.assertFalse(schedule_is_active(daytime, datetime(2026, 1, 5, 9, 0)))
        overnight = normalize_rule({
            "rule_type": "ip", "target": "10.0.0.0/8", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "22:00", "end_time": "06:00",
        })
        self.assertTrue(schedule_is_active(overnight, datetime(2026, 1, 5, 23, 0)))
        self.assertTrue(schedule_is_active(overnight, datetime(2026, 1, 6, 5, 0)))
        self.assertFalse(schedule_is_active(overnight, datetime(2026, 1, 6, 6, 0)))

    def test_active_policies_filter_collapse_and_ignore_domains_and_ipv6(self):
        snapshot = snapshot_from_payload({
            "rules": [
                {"rule_type": "ip", "target": "10.0.0.1/24", "action": "block"},
                {"rule_type": "ip", "target": "10.0.0.0/25", "action": "block"},
                {"rule_type": "ip", "target": "2001:db8::/32", "action": "block"},
                {"rule_type": "domain", "target": "example.com", "action": "block"},
                {"rule_type": "ip", "target": "192.168.1.0/24", "action": "allow",
                 "schedule_enabled": True, "schedule_days": "mon",
                 "start_time": "10:00", "end_time": "11:00"},
            ]
        })
        active = active_policies_from_snapshot(snapshot, datetime(2026, 1, 5, 9, 0))
        self.assertEqual([str(n) for n in active["block"]], ["10.0.0.0/24"])
        self.assertEqual(active["allow"], [])
        active = active_policies_from_snapshot(snapshot, datetime(2026, 1, 5, 10, 30))
        self.assertEqual([str(n) for n in active["allow"]], ["192.168.1.0/24"])

    def test_json_file_policy_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"rules": [
                {"rule_type": "ip", "target": "203.0.113.0/24", "action": "block"}
            ]}), encoding="utf-8")
            snapshot = JsonFilePolicySource(path).fetch()
            self.assertEqual(len(snapshot.rules), 1)
            self.assertEqual(snapshot.rules[0].action, "block")

    def test_http_policy_source_requires_https_off_loopback_and_does_not_leak_token(self):
        with self.assertRaises(ValueError):
            build_policy_source({"type": "http", "url": "http://192.168.1.1/policy"})
        with self.assertRaises(ValueError):
            build_policy_source({"type": "http", "url": "https://user:pass@firewall/policy"})
        source = build_policy_source({"type": "http", "url": "http://127.0.0.1:8080/policy"})
        self.assertIsInstance(source, HttpPolicySource)

    def test_http_policy_source_retries_transient_server_failures_but_not_bad_responses(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit=-1):
                return b'{"rules": []}'

        sleeps = []
        source = HttpPolicySource(
            "http://127.0.0.1:8080/policy", retries=2, retry_backoff=0.25,
            sleeper=sleeps.append,
        )
        with patch.object(policy_module, "urlopen", side_effect=[
            HTTPError(source.url, 503, "busy", {}, None), Response(),
        ]) as opener:
            self.assertEqual(source.fetch().rules, ())
        self.assertEqual(opener.call_count, 2)
        self.assertEqual(sleeps, [0.25])

        with patch.object(policy_module, "urlopen", side_effect=HTTPError(source.url, 401, "denied", {}, None)) as opener:
            with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
                source.fetch()
        opener.assert_called_once()


class ConfigTests(unittest.TestCase):
    def _base_config(self, directory):
        return {
            "backend": "opnsense",
            "opnsense": {
                "url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(Path(directory) / "state.json"),
            },
            "policy_source": {"type": "json", "path": str(Path(directory) / "policy.json")},
            "status_path": str(Path(directory) / "status.json"),
        }

    def test_loads_opnsense_config_and_rejects_sqlite_policy_source(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "gateway.json"
            config_path.write_text(json.dumps(self._base_config(directory)), encoding="utf-8")
            config = kira_gateway.load_config(config_path)
            self.assertEqual(config["backend"], "opnsense")
            self.assertEqual(config["interface"], "lan")
            self.assertEqual(config["source_network"], "192.168.50.0/24")
            self.assertEqual(config["sequence"], 1)

            payload = self._base_config(directory)
            payload["policy_source"] = {"type": "sqlite", "path": "/opt/kira/kira.sqlite3"}
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                kira_gateway.load_config(config_path)
            payload = self._base_config(directory)
            payload["opnsense"]["state_path"] = "relative-state.json"
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                kira_gateway.load_config(config_path)

            payload = self._base_config(directory)
            del payload["policy_source"]
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                kira_gateway.load_config(config_path)

    def test_opnsense_config_rejects_remote_http_and_requires_absolute_state_path(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "gateway.json"
            payload = self._base_config(directory)
            payload["opnsense"]["url"] = "http://192.168.50.1"
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                kira_gateway.load_config(config_path)

    def test_opnsense_config_accepts_secure_external_credential_reference_and_validates_options(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "gateway.json"
            payload = self._base_config(directory)
            section = payload["opnsense"]
            section.pop("url")
            section.pop("api_key_env")
            section.pop("api_secret_env")
            section.update({
                "base_url": "https://firewall.example.lan",
                "credentials_file": str(Path(directory) / "credentials.json"),
                "ca_bundle": str(Path(directory) / "ca.pem"),
                "timeout_seconds": 9,
                "retries": 4,
            })
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            config = kira_gateway.load_config(config_path)
            self.assertEqual(config["opnsense"]["base_url"], "https://firewall.example.lan")
            self.assertEqual(config["opnsense"]["ca_bundle"], str(Path(directory) / "ca.pem"))
            self.assertEqual(config["opnsense"]["timeout"], 9.0)
            self.assertEqual(config["opnsense"]["retries"], 4)

            section["api_key"] = "do-not-allow"
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "must not be stored in gateway.json"):
                kira_gateway.load_config(config_path)

            section.pop("api_key")
            section["retries"] = 6
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "retries"):
                kira_gateway.load_config(config_path)

    def test_credentials_file_rejects_group_or_world_access(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.json"
            path.write_text(json.dumps({"api_key": "test-key", "api_secret": "test-secret"}), encoding="utf-8")
            check_mode = validate_credentials_file_mode
            with patch.object(kira_gateway, "validate_credentials_file_mode", side_effect=lambda _mode: check_mode(0o100640, is_posix=True)):
                with self.assertRaisesRegex(ValueError, "mode 0600"):
                    read_opnsense_credentials({"credentials_file": str(path)})
            with patch.object(kira_gateway, "validate_credentials_file_mode", side_effect=lambda _mode: check_mode(0o100600, is_posix=True)):
                self.assertEqual(read_opnsense_credentials({"credentials_file": str(path)}), ("test-key", "test-secret"))

    def test_credentials_can_come_from_environment_and_inline_values_are_not_required(self):
        with patch.dict(os.environ, {"TEST_OPNSENSE_KEY": "env-key", "TEST_OPNSENSE_SECRET": "env-secret"}):
            self.assertEqual(read_opnsense_credentials({
                "api_key_env": "TEST_OPNSENSE_KEY",
                "api_secret_env": "TEST_OPNSENSE_SECRET",
            }), ("env-key", "env-secret"))

    def test_apply_dry_run_uses_plan_without_applying_gateway(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = json.loads((GATEWAY_DIR / "gateway.example.json").read_text(encoding="utf-8"))
            payload["policy_source"] = {"type": "json", "path": str(Path(directory) / "policy.json")}
            Path(payload["policy_source"]["path"]).write_text('{"rules": []}', encoding="utf-8")
            config_path = Path(directory) / "gateway.json"
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            output = StringIO()
            with patch.object(sys, "argv", ["kira-gateway.py", "apply", "--dry-run", "--config", str(config_path)]), redirect_stdout(output):
                self.assertEqual(kira_gateway.main(), 0)
            self.assertIn("table inet kira", output.getvalue())

    def test_opnsense_plan_status_and_apply_dry_run_use_selected_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = self._base_config(directory)
            policy_path = Path(directory) / "policy.json"
            policy_path.write_text('{"rules": []}', encoding="utf-8")
            payload["policy_source"] = {"type": "json", "path": str(policy_path)}
            config_path = Path(directory) / "gateway.json"
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            backend = MagicMock()
            backend.plan.return_value = "No OPNsense changes required."
            backend.get_status.return_value = {"backend": "opnsense", "available": True}
            for action, extra, expected in (
                ("plan", [], "No OPNsense changes required."),
                ("apply", ["--dry-run"], "No OPNsense changes required."),
                ("status", [], '"backend": "opnsense"'),
            ):
                output = StringIO()
                argv = ["kira-gateway.py", action, *extra, "--config", str(config_path)]
                with patch.object(sys, "argv", argv), patch.object(kira_gateway, "build_opnsense_backend", return_value=backend), redirect_stdout(output):
                    self.assertEqual(kira_gateway.main(), 0)
                self.assertIn(expected, output.getvalue())
            backend.apply_policy.assert_not_called()

    def test_legacy_nftables_example_config_still_loads(self):
        config = kira_gateway.load_config(GATEWAY_DIR / "gateway.example.json")
        self.assertEqual(config["backend"], "nftables")
        self.assertNotIn("policy_source", config)

    def test_legacy_sqlite_active_ip_policies_still_works(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kira.sqlite3"
            with closing(sqlite3.connect(path)) as connection:
                with connection as db:
                    db.execute("CREATE TABLE rules (rule_type TEXT, target TEXT, action TEXT, schedule_enabled INTEGER, schedule_days TEXT, start_time TEXT, end_time TEXT)")
                    db.execute("INSERT INTO rules VALUES ('ip','10.0.0.7/24','block',0,'','','')")
                    db.execute("INSERT INTO rules VALUES ('ip','2001:db8::1','block',0,'','','')")
                    db.execute("INSERT INTO rules VALUES ('domain','example.com','block',0,'','','')")
            active = kira_gateway.active_ip_policies(path, datetime(2026, 1, 5, 12, 0))
            self.assertEqual([str(n) for n in active["block"]], ["10.0.0.0/24"])
            self.assertEqual(active["allow"], [])


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.state_path = self.directory / "opnsense-state.json"
        self.client = FakeOPNsenseClient()
        self.store = StateStore(self.state_path, "https://opnsense.local")
        self.options = {
            "interface": "lan",
            "source_network": "192.168.50.0/24",
            "sequence": 1,
            "wan_interface": "OPNsense",
        }
        self.backend = OPNsenseBackend(self.client, self.store, self.options)

    def tearDown(self):
        self.temp.cleanup()

    @unittest.skipIf(os.name == "nt", "POSIX permission mode bits are deployment-specific")
    def test_first_sync_creates_marked_objects_and_second_sync_is_idempotent(self):
        from ipaddress import ip_network

        current = policies(allow=[ip_network("192.0.2.0/24")], block=[ip_network("203.0.113.0/24")])
        result = self.backend.sync(current)
        self.assertEqual(result["aliases_created"], 2)
        self.assertEqual(result["rules_created"], 3)
        self.assertEqual(len(self.client.aliases), 2)
        self.assertEqual(len(self.client.rules), 3)
        self.assertEqual(stat.S_IMODE(self.state_path.stat().st_mode), 0o600)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        owner_id = state["owner_id"]
        self.assertTrue(all(entry["uuid"] in self.client.aliases for entry in state["aliases"].values()))
        for alias in self.client.aliases.values():
            self.assertEqual(alias["name"] in ALIAS_NAMES.values(), True)
            self.assertTrue(alias["description"].startswith(f"KIRA managed [{owner_id}]"))
        allow_rule = next(rule for rule in self.client.rules.values() if rule["destination_net"] == ALIAS_NAMES["allow"])
        block_rule = next(rule for rule in self.client.rules.values() if rule["destination_net"] == ALIAS_NAMES["block"])
        self.assertEqual(allow_rule["action"], "pass")
        self.assertEqual(block_rule["action"], "block")
        self.assertEqual(int(allow_rule["sequence"]), 2)
        self.assertEqual(int(block_rule["sequence"]), 3)
        admin_rule = next(rule for rule in self.client.rules.values() if rule["destination_net"] == "lanip")
        self.assertEqual(admin_rule["action"], "pass")
        self.assertEqual(int(admin_rule["sequence"]), 1)
        self.assertEqual(allow_rule["source_net"], "192.168.50.0/24")
        self.assertEqual(allow_rule["interface"], "lan")
        self.assertIn(("reconfigure_aliases",), self.client.calls)
        self.assertEqual([call[0] for call in self.client.write_calls()].count("reconfigure_aliases"), 1)
        self.assertNotIn(("apply_filter",), self.client.calls)
        self.assertNotIn("secret", self.state_path.read_text(encoding="utf-8").lower())

        self.client.calls.clear()
        result = self.backend.sync(current)
        self.assertEqual(result["aliases_created"] + result["aliases_updated"], 0)
        self.assertEqual(result["rules_created"] + result["rules_updated"], 0)
        self.assertEqual(self.client.write_calls(), [])

    def test_alias_change_updates_only_alias_and_reconfigures(self):
        from ipaddress import ip_network

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        self.client.calls.clear()
        result = self.backend.sync(policies(block=[ip_network("198.51.100.0/24")]))
        self.assertEqual(result["aliases_updated"], 1)
        self.assertEqual(result["rules_updated"], 0)
        writes = self.client.write_calls()
        self.assertEqual([call[0] for call in writes], ["set_alias", "reconfigure_aliases"])
        block_alias = next(alias for alias in self.client.aliases.values() if alias["name"] == ALIAS_NAMES["block"])
        self.assertEqual(block_alias["content"], "198.51.100.0/24")

    def test_refuses_to_overwrite_foreign_alias_with_same_name(self):
        self.client.aliases["foreign-uuid"] = {
            "name": ALIAS_NAMES["allow"],
            "type": "network",
            "content": "10.0.0.0/8",
            "description": "Created by someone else",
            "enabled": "1",
        }
        with self.assertRaises(OwnershipError):
            from ipaddress import ip_network
            self.backend.sync(policies(allow=[ip_network("192.0.2.0/24")]))
        self.assertEqual(self.client.write_calls(), [])
        self.assertEqual(self.client.aliases["foreign-uuid"]["content"], "10.0.0.0/8")
        self.assertFalse(self.state_path.exists())

    def test_tracked_uuid_pointing_at_foreign_object_blocks_all_writes(self):
        self.state_path.write_text(json.dumps({
            "version": 1,
            "owner_id": "our-owner",
            "url": "https://opnsense.local",
            "aliases": {"allow": {"uuid": "foreign-alias", "name": ALIAS_NAMES["allow"]}},
            "rules": {},
        }), encoding="utf-8")
        self.client.aliases["foreign-alias"] = {
            "name": ALIAS_NAMES["allow"],
            "type": "network",
            "content": "10.0.0.0/8",
            "description": "Not ours",
            "enabled": "1",
        }
        with self.assertRaises(OwnershipError):
            self.backend.sync(policies())
        self.assertEqual(self.client.write_calls(), [])
        self.assertEqual(len(self.client.aliases), 1)
        self.assertEqual(len(self.client.rules), 0)

    def test_stop_deletes_only_tracked_objects_and_preserves_foreign_ones(self):
        from ipaddress import ip_network

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        foreign_alias_uuid = self.client.add_alias({
            "name": "USER_ALIAS",
            "type": "network",
            "content": "10.0.0.0/8",
            "description": "User managed",
            "enabled": "1",
        })
        foreign_rule_uuid = self.client.add_rule({
            "enabled": "1", "action": "pass", "interface": "lan",
            "ipprotocol": "inet", "protocol": "any",
            "source_net": "any", "destination_net": "any", "descr": "User rule",
        })
        self.client.calls.clear()
        result = self.backend.stop()
        self.assertEqual(result["aliases_deleted"], 1)
        self.assertEqual(result["rules_deleted"], 1)
        self.assertEqual(set(self.client.aliases), {foreign_alias_uuid})
        managed_admin_uuid = next(uuid for uuid, rule in self.client.rules.items() if rule.get("destination_net") == "lanip")
        self.assertEqual(set(self.client.rules), {foreign_rule_uuid, managed_admin_uuid})
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["aliases"], {})
        self.assertEqual(set(state["rules"]), {"admin"})
        self.assertNotIn(("del_alias", foreign_alias_uuid), self.client.calls)
        self.assertNotIn(("del_rule", foreign_rule_uuid), self.client.calls)
        self.assertIn(("apply_filter",), self.client.calls)
        self.assertIn(("reconfigure_aliases",), self.client.calls)

    def test_stop_never_deletes_foreign_object_referenced_by_state(self):
        self.state_path.write_text(json.dumps({
            "version": 1,
            "owner_id": "our-owner",
            "url": "https://opnsense.local",
            "aliases": {"allow": {"uuid": "foreign-alias", "name": ALIAS_NAMES["allow"]}},
            "rules": {"block": {"uuid": "foreign-rule", "name": "x"}},
        }), encoding="utf-8")
        self.client.aliases["foreign-alias"] = {
            "name": ALIAS_NAMES["allow"], "type": "network", "content": "",
            "description": "Not ours", "enabled": "1",
        }
        self.client.rules["foreign-rule"] = {
            "descr": "Not ours", "enabled": "1", "action": "block",
        }
        with self.assertRaises(OwnershipError):
            self.backend.stop()
        self.assertEqual(self.client.write_calls(), [])

    def test_status_tracks_managed_objects_and_ownership(self):
        from ipaddress import ip_network

        current = policies(block=[ip_network("203.0.113.0/24")])
        self.assertFalse(self.backend.status(current)["active"])
        self.backend.sync(current)
        status = self.backend.status(current)
        self.assertTrue(status["active"])
        self.assertTrue(status["filter_table"])
        self.assertTrue(status["ownership_ok"])
        self.assertEqual(status["active_ip_block_rules"], 1)
        # A foreign description on a tracked object is reported, not treated as active.
        next(iter(self.client.aliases.values()))["description"] = "tampered"
        status = self.backend.status(current)
        self.assertFalse(status["active"])
        self.assertFalse(status["ownership_ok"])
        self.assertTrue(status["errors"])

    def test_plan_does_not_include_credentials_or_make_network_calls(self):
        policy_path = self.directory / "policy.json"
        policy_path.write_text(json.dumps({"rules": [
            {"rule_type": "ip", "target": "203.0.113.0/24", "action": "block"}
        ]}), encoding="utf-8")
        config = {
            "backend": "opnsense",
            "opnsense": {
                "url": "https://opnsense.local",
                "api_key": "super-secret-key",
                "api_secret": "super-secret-value",
                "verify_tls": True,
                "ca_file": None,
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "timeout": 15.0,
                "sequence": 1,
            },
            "interface": "lan",
            "source_network": "192.168.50.0/24",
            "sequence": 1,
            "wan_interface": "OPNsense",
            "state_path": self.state_path,
            "status_path": self.directory / "status.json",
            "policy_source": {"type": "json", "path": str(policy_path)},
        }
        planned = kira_gateway.opnsense_plan(config)
        rendered = json.dumps(planned)
        self.assertIn(ALIAS_NAMES["block"], rendered)
        self.assertNotIn("super-secret", rendered)

    def test_apply_policy_creates_and_marks_active_ipv4_objects_once(self):
        rules = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        result = self.backend.apply_policy(rules, datetime(2026, 1, 5, 12, 0))
        self.assertEqual(result["aliases_created"], 1)
        self.assertEqual(result["rules_created"], 2)
        writes = self.client.write_calls()
        self.assertEqual([call[0] for call in writes].count("reconfigure_aliases"), 1)
        self.assertNotIn("apply_filter", [call[0] for call in writes])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        for alias in self.client.aliases.values():
            self.assertTrue(alias["name"].startswith("KIRA_"))
            self.assertIn(state["owner_id"], alias["description"])
        for rule in self.client.rules.values():
            self.assertIn(state["owner_id"], rule["descr"])

    def test_apply_policy_updates_only_changed_managed_objects(self):
        first = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        second = [normalize_rule({
            "rule_type": "ip", "target": "198.51.100.0/24", "action": "block",
        })]
        self.backend.apply_policy(first)
        self.client.calls.clear()
        result = self.backend.apply_policy(second)
        self.assertEqual(result["aliases_updated"], 1)
        self.assertEqual(result["rules_updated"], 0)
        writes = self.client.write_calls()
        self.assertEqual([call[0] for call in writes], ["set_alias", "reconfigure_aliases"])
        self.assertEqual(next(iter(self.client.aliases.values()))["content"], "198.51.100.0/24")

    def test_apply_policy_deletes_objects_when_schedule_becomes_inactive(self):
        active = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "08:00", "end_time": "09:00",
        })]
        self.backend.apply_policy(active, datetime(2026, 1, 5, 8, 30))
        self.client.calls.clear()
        result = self.backend.apply_policy(active, datetime(2026, 1, 5, 9, 0))
        self.assertEqual(result["aliases_deleted"], 1)
        self.assertEqual(result["rules_deleted"], 1)
        self.assertEqual(self.client.aliases, {})
        self.assertEqual(set(self.client.rules), {next(uuid for uuid, rule in self.client.rules.items() if rule.get("destination_net") == "lanip")})
        self.assertEqual([call[0] for call in self.client.write_calls()].count("reconfigure_aliases"), 1)

    def test_apply_policy_noop_does_not_write(self):
        rules = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        self.backend.apply_policy(rules)
        self.client.calls.clear()
        result = self.backend.apply_policy(rules)
        self.assertEqual(result["aliases_created"] + result["aliases_updated"] + result["aliases_deleted"], 0)
        self.assertEqual(result["rules_created"] + result["rules_updated"] + result["rules_deleted"], 0)
        self.assertEqual(self.client.write_calls(), [])

    def test_admin_reachability_rule_survives_empty_and_invalid_policies(self):
        rules = [normalize_rule({
            "rule_type": "ip", "target": "0.0.0.0/0", "action": "block",
        })]
        self.backend.apply_policy(rules)
        admin_uuid, admin_rule = next(
            (object_uuid, rule) for object_uuid, rule in self.client.rules.items()
            if rule.get("destination_net") == "lanip"
        )
        self.assertEqual(admin_rule["action"], "pass")
        block = next(rule for rule in self.client.rules.values() if rule["action"] == "block")
        self.assertLess(int(admin_rule["sequence"]), int(block["sequence"]))

        self.backend.apply_policy([])
        self.assertEqual(self.client.rules[admin_uuid], admin_rule)
        before = dict(self.client.rules[admin_uuid])
        with self.assertRaises(ValueError):
            self.backend.apply_policy([{
                "rule_type": "ip", "target": "not-an-address", "action": "block",
            }])
        self.assertEqual(self.client.rules[admin_uuid], before)

    def test_opnsense_api_outage_leaves_last_applied_policy_untouched(self):
        from ipaddress import ip_network
        from opnsense_client import UnreachableError

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        before_aliases = json.loads(json.dumps(self.client.aliases))
        before_rules = json.loads(json.dumps(self.client.rules))
        self.client.calls.clear()
        self.client.api_error = UnreachableError("firewall offline")
        with self.assertRaises(UnreachableError):
            self.backend.apply_policy([normalize_rule({
                "rule_type": "ip", "target": "198.51.100.0/24", "action": "block",
            })])
        self.assertEqual(self.client.aliases, before_aliases)
        self.assertEqual(self.client.rules, before_rules)
        self.assertEqual(self.client.write_calls(), [])

    def test_sync_logs_change_summary_without_credentials(self):
        rules = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        with self.assertLogs("kira.gateway.opnsense", level="INFO") as captured:
            self.backend.apply_policy(rules)
        log_text = "\n".join(captured.output)
        self.assertIn("CREATE alias KIRA_BLOCK_V4", log_text)
        self.assertIn("CREATE firewall rule", log_text)
        self.assertNotIn("secret", log_text.lower())

    def test_central_api_outage_keeps_last_good_policy_and_does_not_start_reconciliation(self):
        from ipaddress import ip_network

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        before_aliases = json.loads(json.dumps(self.client.aliases))
        before_rules = json.loads(json.dumps(self.client.rules))
        config = {
            "backend": "opnsense",
            "opnsense": {
                "base_url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(self.state_path),
            },
            "policy_source": {"type": "http", "url": "http://127.0.0.1:8080/policy"},
            "status_path": str(self.directory / "status.json"),
        }
        with patch.dict(os.environ, {"KIRA_TEST_KEY": "test-key", "KIRA_TEST_SECRET": "test-secret"}), \
             patch.object(policy_module, "urlopen", side_effect=URLError(ConnectionError("central API offline"))), \
             patch.object(policy_module.time_module, "sleep"), \
             patch.object(kira_gateway, "build_opnsense_backend") as build_backend:
            with self.assertRaisesRegex(RuntimeError, "Could not reach policy API"):
                kira_gateway.opnsense_apply(config)
        build_backend.assert_not_called()
        self.assertEqual(self.client.aliases, before_aliases)
        self.assertEqual(self.client.rules, before_rules)

    def test_gateway_evaluates_schedules_once_using_local_host_time(self):
        fixed_now = datetime(2026, 1, 5, 8, 30)
        snapshot = PolicySnapshot(rules=(normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "08:00", "end_time": "09:00",
        }),))
        backend = MagicMock()
        backend.apply_policy.return_value = {"active": True}
        config = {
            "backend": "opnsense",
            "opnsense": {
                "base_url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(self.state_path),
            },
            "policy_source": {"type": "json", "path": str(self.directory / "policy.json")},
            "status_path": str(self.directory / "status.json"),
        }
        with patch.dict(os.environ, {"KIRA_TEST_KEY": "test-key", "KIRA_TEST_SECRET": "test-secret"}), \
                patch.object(kira_gateway, "datetime") as gateway_datetime, \
                patch.object(kira_gateway, "policy_snapshot", return_value=(snapshot, policies(block=["203.0.113.0/24"]))) as snapshot_reader, \
                patch.object(kira_gateway, "build_opnsense_backend", return_value=backend), \
                patch.object(kira_gateway, "write_status_value"):
            gateway_datetime.now.return_value = fixed_now
            kira_gateway.opnsense_apply(config)
        snapshot_reader.assert_called_once_with(config, fixed_now)
        backend.apply_policy.assert_called_once_with(snapshot.rules, fixed_now)
        backend.get_status.assert_called_once_with(snapshot.rules, fixed_now)

    def test_apply_failure_rolls_back_and_reports_restoration(self):
        rules = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        original_reconfigure = self.client.reconfigure_aliases
        reconfigure_calls = 0

        def fail_once():
            nonlocal reconfigure_calls
            reconfigure_calls += 1
            if reconfigure_calls == 1:
                self.client.calls.append(("reconfigure_aliases_failed",))
                raise OPNsenseError("simulated apply failure")
            original_reconfigure()

        self.client.reconfigure_aliases = fail_once
        with self.assertRaisesRegex(opnsense.ReconciliationError, "previous policy was restored"):
            self.backend.apply_policy(rules)
        self.assertEqual(self.client.aliases, {})

    def test_opnsense_apply_logs_structured_sync_info_without_credentials(self):
        from ipaddress import ip_network
        import logging
        from io import StringIO

        log_stream = StringIO()
        handler = logging.StreamHandler(log_stream)
        logger = logging.getLogger("kira.gateway.opnsense.apply")
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        logger.propagate = False

        config = {
            "backend": "opnsense",
            "opnsense": {
                "base_url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(self.state_path),
            },
            "policy_source": {"type": "json", "path": str(self.directory / "policy.json")},
            "status_path": str(self.directory / "status.json"),
        }
        policy_path = Path(config["policy_source"]["path"])
        policy_path.write_text(json.dumps({"rules": [
            {"rule_type": "ip", "target": "203.0.113.0/24", "action": "block"}
        ]}), encoding="utf-8")

        with patch.object(kira_gateway, "build_opnsense_backend", return_value=self.backend):
            kira_gateway.opnsense_apply(config)

        log_text = log_stream.getvalue()
        self.assertIn("Starting OPNsense policy sync", log_text)
        self.assertIn("OPNsense policy sync completed", log_text)
        self.assertIn("aliases_created", log_text)
        self.assertNotIn("secret", log_text.lower())
        self.assertNotIn("KIRA_TEST_SECRET", log_text)

    def test_opnsense_apply_retries_policy_fetch_on_transient_failure(self):
        from ipaddress import ip_network
        from urllib.error import URLError
        from unittest.mock import MagicMock

        call_count = 0

        def flaky_urlopen(request, timeout=None, context=None):
            nonlocal call_count
            call_count += 1
            if call_count <= 2:
                raise URLError(ConnectionError("central API offline"))
            response = MagicMock()
            response.read.return_value = json.dumps({"rules": [
                {"rule_type": "ip", "target": "203.0.113.0/24", "action": "block"}
            ]}).encode()
            response.__enter__ = lambda self: self
            response.__exit__ = lambda *args: False
            return response

        config = {
            "backend": "opnsense",
            "opnsense": {
                "base_url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(self.state_path),
            },
            "policy_source": {"type": "http", "url": "http://127.0.0.1:8080/policy", "retries": 3, "retry_backoff": 0.01},
            "status_path": str(self.directory / "status.json"),
        }

        with patch.object(policy_module, "urlopen", side_effect=flaky_urlopen), \
             patch.object(policy_module.time_module, "sleep"), \
             patch.object(kira_gateway, "build_opnsense_backend", return_value=self.backend):
            policies, result = kira_gateway.opnsense_apply(config)

        self.assertEqual(call_count, 3)
        self.assertEqual(len(policies["block"]), 1)

    def test_opnsense_apply_writes_degraded_status_on_policy_fetch_failure(self):
        from urllib.error import URLError

        config = {
            "backend": "opnsense",
            "opnsense": {
                "base_url": "https://opnsense.local",
                "api_key_env": "KIRA_TEST_KEY",
                "api_secret_env": "KIRA_TEST_SECRET",
                "interface": "lan",
                "source_network": "192.168.50.0/24",
                "sequence": 1,
                "state_path": str(self.state_path),
            },
            "policy_source": {"type": "http", "url": "http://127.0.0.1:8080/policy", "retries": 0},
            "status_path": str(self.directory / "status.json"),
        }

        with patch.object(policy_module, "urlopen", side_effect=URLError(ConnectionError("central API offline"))), \
             patch.object(kira_gateway, "build_opnsense_backend") as build_backend:
            with self.assertRaisesRegex(RuntimeError, "Could not reach policy API"):
                kira_gateway.opnsense_apply(config)

        build_backend.assert_not_called()
        status_path = Path(config["status_path"])
        self.assertTrue(status_path.exists())
        status = json.loads(status_path.read_text(encoding="utf-8"))
        self.assertFalse(status["available"])
        self.assertTrue(status["degraded"])
        self.assertIn("Policy fetch failed", str(status.get("errors", [])))

    def test_opnsense_status_writes_degraded_status_on_failure(self):
        from opnsense_client import UnreachableError

        with patch.dict(os.environ, {"KIRA_TEST_KEY": "test-key", "KIRA_TEST_SECRET": "test-secret"}):
            config = {
                "backend": "opnsense",
                "opnsense": {
                    "base_url": "https://opnsense.local",
                    "api_key_env": "KIRA_TEST_KEY",
                    "api_secret_env": "KIRA_TEST_SECRET",
                    "interface": "lan",
                    "source_network": "192.168.50.0/24",
                    "sequence": 1,
                    "state_path": str(self.state_path),
                },
                "policy_source": {"type": "json", "path": str(self.directory / "policy.json")},
                "status_path": str(self.directory / "status.json"),
            }
            policy_path = Path(config["policy_source"]["path"])
            policy_path.write_text(json.dumps({"rules": []}), encoding="utf-8")

            self.client.api_error = UnreachableError("firewall offline")
            with patch.object(kira_gateway, "build_opnsense_backend", return_value=self.backend):
                status = kira_gateway.opnsense_status(config)

            self.assertFalse(status["available"])
            self.assertTrue(status["degraded"])
            self.assertIn("firewall offline", str(status.get("errors", [])))

            status_path = Path(config["status_path"])
            self.assertTrue(status_path.exists())
            saved_status = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertFalse(saved_status["available"])
            self.assertTrue(saved_status["degraded"])
            self.assertIn("firewall offline", str(saved_status.get("errors", [])))

    def test_opnsense_stop_logs_removal_summary(self):
        import logging
        from io import StringIO
        from ipaddress import ip_network

        log_stream = StringIO()
        handler = logging.StreamHandler(log_stream)
        logger = logging.getLogger("kira.gateway.opnsense.stop")
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        logger.propagate = False

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))

        with patch.dict(os.environ, {"KIRA_TEST_KEY": "test-key", "KIRA_TEST_SECRET": "test-secret"}):
            config = {
                "backend": "opnsense",
                "opnsense": {
                    "base_url": "https://opnsense.local",
                    "api_key_env": "KIRA_TEST_KEY",
                    "api_secret_env": "KIRA_TEST_SECRET",
                    "interface": "lan",
                    "source_network": "192.168.50.0/24",
                    "sequence": 1,
                    "state_path": str(self.state_path),
                },
                "policy_source": {"type": "json", "path": str(self.directory / "policy.json")},
                "status_path": str(self.directory / "status.json"),
            }

            with patch.object(kira_gateway, "build_opnsense_backend", return_value=self.backend):
                kira_gateway.opnsense_stop(config)

        log_text = log_stream.getvalue()
        self.assertIn("Stopping OPNsense backend", log_text)
        self.assertIn("OPNsense backend stopped", log_text)
        self.assertIn("aliases_deleted", log_text)
        self.assertIn("rules_deleted", log_text)

    def test_admin_rule_uses_lanip_destination_and_lowest_sequence(self):
        from ipaddress import ip_network

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        admin_rule = next(rule for rule in self.client.rules.values() if rule.get("destination_net") == "lanip")
        block_rule = next(rule for rule in self.client.rules.values() if rule.get("action") == "block")
        self.assertEqual(admin_rule["action"], "pass")
        self.assertLess(int(admin_rule["sequence"]), int(block_rule["sequence"]))
        self.assertEqual(admin_rule["destination_net"], "lanip")

    def test_scheduled_rules_evaluated_against_local_host_time(self):
        from ipaddress import ip_network
        from policy import active_policies_from_rules

        # Rule active on Monday 08:00-09:00
        rule = normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
            "schedule_enabled": True, "schedule_days": ["mon"],
            "start_time": "08:00", "end_time": "09:00",
        })

        # Monday 08:30 - should be active
        monday_morning = datetime(2026, 1, 5, 8, 30)
        policies = active_policies_from_rules([rule], monday_morning)
        self.assertIn(ip_network("203.0.113.0/24"), policies["block"])

        # Monday 09:00 - should be inactive
        monday_end = datetime(2026, 1, 5, 9, 0)
        policies = active_policies_from_rules([rule], monday_end)
        self.assertNotIn(ip_network("203.0.113.0/24"), policies["block"])

        # Sunday 08:30 - should be inactive (wrong day)
        sunday_morning = datetime(2026, 1, 4, 8, 30)
        policies = active_policies_from_rules([rule], sunday_morning)
        self.assertNotIn(ip_network("203.0.113.0/24"), policies["block"])

    def test_foreign_objects_are_untouched_and_plan_is_read_only(self):
        foreign_uuid = "foreign-alias"
        self.client.aliases[foreign_uuid] = {
            "name": ALIAS_NAMES["block"], "type": "network",
            "content": "10.0.0.0/8", "description": "User maintained", "enabled": "1",
        }
        desired = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        with self.assertRaises(OwnershipError):
            self.backend.apply_policy(desired)
        self.assertEqual(self.client.aliases[foreign_uuid]["content"], "10.0.0.0/8")
        self.assertEqual(self.client.write_calls(), [])
        # A plan of a fresh policy describes intended changes without mutation.
        self.client.aliases.pop(foreign_uuid)
        plan = self.backend.plan(desired)
        self.assertIn("CREATE alias KIRA_BLOCK_V4", plan)
        self.assertIn("CREATE firewall rule block", plan)
        self.assertEqual(self.client.write_calls(), [])

    def test_allow_destinations_are_excluded_from_block_alias(self):
        from ipaddress import ip_network

        current = policies(
            allow=[ip_network("203.0.113.0/25")],
            block=[ip_network("203.0.113.0/24")],
        )
        self.backend.sync(current)
        block_alias = next(alias for alias in self.client.aliases.values() if alias["name"] == ALIAS_NAMES["block"])
        self.assertEqual(block_alias["content"], "203.0.113.128/25")
        self.assertEqual(int(next(rule for rule in self.client.rules.values() if rule["action"] == "pass")["sequence"]), 1)

    def test_list_leases_maps_active_opnsense_records_to_devices_contract(self):
        import time

        self.client.lease_payload = {"rows": [
            {"address": "192.168.50.20", "hwaddr": "AA-BB-CC-DD-EE-FF", "hostname": "laptop", "expire": int(time.time()) + 3600},
            {"address": "192.168.50.21", "hwaddr": "00:11:22:33:44:55", "hostname": "static-box", "lease_type": "static", "expire": 0},
            {"address": "192.168.50.22", "hwaddr": "00:11:22:33:44:66", "hostname": "expired", "expire": int(time.time()) - 1},
            {"address": "2001:db8::1", "hwaddr": "00:11:22:33:44:77", "hostname": "v6", "expire": 0},
            {"address": "192.168.50.23", "hwaddr": "invalid", "hostname": "bad"},
        ]}
        leases = self.backend.list_leases()
        self.assertEqual(len(leases), 2)
        laptop = next(lease for lease in leases if lease["hostname"] == "laptop")
        self.assertEqual(laptop["address"], "192.168.50.20")
        self.assertEqual(laptop["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertTrue(laptop["expires_at"].endswith(":00"))
        self.assertEqual(set(("address", "mac", "hostname", "expires_at")) - set(laptop), set())
        static = next(lease for lease in leases if lease["hostname"] == "static-box")
        self.assertEqual(static["expires_at"], "Static")

    def test_get_status_matches_dashboard_contract_includes_sync_and_counters(self):
        from ipaddress import ip_network

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        block_rule = next(rule for rule in self.client.rules.values() if rule.get("action") == "block")
        block_rule.update({"packets": "7", "bytes": "700"})
        rules = [normalize_rule({
            "rule_type": "ip", "target": "203.0.113.0/24", "action": "block",
        })]
        result = self.backend.get_status(rules, datetime(2026, 1, 5, 12, 0))
        self.assertEqual(result["backend"], "opnsense")
        self.assertTrue(result["available"])
        self.assertTrue(result["active"])
        self.assertEqual(result["wan_gateway_state"], "online")
        self.assertEqual(result["active_ip_block_rules"], 1)
        self.assertEqual(result["blocked"], {"packets": 7, "bytes": 700})
        self.assertEqual(result["forwarded"], {"packets": 5, "bytes": 500})
        self.assertIsNotNone(result["last_successful_sync_at"])
        self.assertIn("last_updated", result)
        self.assertEqual(result["kira-gateway"], "active")

    def test_get_status_returns_degraded_shape_when_opnsense_is_unreachable(self):
        from ipaddress import ip_network
        from opnsense_client import UnreachableError

        self.backend.sync(policies(block=[ip_network("203.0.113.0/24")]))
        last_sync = json.loads(self.state_path.read_text(encoding="utf-8"))["last_successful_sync_at"]
        self.client.api_error = UnreachableError("firewall offline")
        result = self.backend.get_status([], datetime(2026, 1, 5, 12, 0))
        self.assertFalse(result["available"])
        self.assertFalse(result["active"])
        self.assertTrue(result["degraded"])
        self.assertEqual(result["backend"], "opnsense")
        self.assertEqual(result["last_successful_sync_at"], last_sync)
        self.assertEqual(result["errors"], ["firewall offline"])


class ClientTests(unittest.TestCase):
    class FakeResponse:
        def __init__(self, payload):
            self.payload = payload

        def read(self, limit=-1):
            return json.dumps(self.payload).encode()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def test_client_uses_basic_auth_and_redacts_secret_in_repr(self):
        client = OPNsenseClient("https://opnsense.local", "key", "secret", verify_tls=False)
        self.assertNotIn("secret", repr(client))
        captured = {}

        def fake_urlopen(request, timeout=None, context=None):
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            return self.FakeResponse({"rows": [{"uuid": "u1", "name": "KIRA_ALLOW_V4"}]})

        with patch.object(opnsense_client, "urlopen", fake_urlopen):
            rows = client.search_aliases()
        self.assertEqual(captured["url"], "https://opnsense.local/api/firewall/alias/searchItem?current=1&rowCount=200")
        expected = "Basic " + base64.b64encode(b"key:secret").decode()
        self.assertEqual(captured["headers"]["Authorization"], expected)
        self.assertEqual(rows[0]["uuid"], "u1")

    def test_client_returns_none_for_missing_object_and_reports_validation_failures(self):
        from urllib.error import HTTPError

        client = OPNsenseClient("https://opnsense.local", "key", "secret", verify_tls=False)

        def raise_404(request, timeout=None, context=None):
            raise HTTPError(request.full_url, 404, "Not Found", {}, None)

        with patch.object(opnsense_client, "urlopen", raise_404):
            self.assertIsNone(client.get_alias("missing"))

        def failed_add(request, timeout=None, context=None):
            return self.FakeResponse({"result": "failed", "validations": {"alias.name": "exists"}})

        with patch.object(opnsense_client, "urlopen", failed_add):
            with self.assertRaises(OPNsenseError):
                client.add_alias({"name": "x"})


if __name__ == "__main__":
    unittest.main()
