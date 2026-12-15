import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from datetime import datetime

import server


class RuleValidationTests(unittest.TestCase):
    def test_normalizes_domain_and_default_schedule(self):
        rule = server.normalize_rule({"target": "Example.COM.", "action": "block"})
        self.assertEqual(rule, ("domain", "example.com", "block", "", 0, "", "", ""))

    def test_accepts_ipv4_cidr_and_canonicalizes_network(self):
        rule = server.normalize_rule({"rule_type": "ip", "target": "192.168.1.13/24", "action": "allow"})
        self.assertEqual(rule[:3], ("ip", "192.168.1.0/24", "allow"))

    def test_accepts_ipv6_address(self):
        rule = server.normalize_rule({"rule_type": "ip", "target": "2001:0db8::1", "action": "block"})
        self.assertEqual(rule[:3], ("ip", "2001:db8::1", "block"))

    def test_scheduled_rule_sorts_days_and_keeps_times(self):
        rule = server.normalize_rule({
            "target": "example.com", "action": "block", "schedule_enabled": True,
            "schedule_days": ["fri", "mon", "wed"], "start_time": "21:00", "end_time": "07:00",
        })
        self.assertEqual(rule[4:], (1, "mon,wed,fri", "21:00", "07:00"))

    def test_rejects_invalid_domains_and_addresses(self):
        for payload in (
            {"target": "not a domain", "action": "block"},
            {"rule_type": "ip", "target": "300.2.2.2", "action": "block"},
            {"rule_type": "unknown", "target": "example.com", "action": "block"},
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                server.normalize_rule(payload)

    def test_rejects_incomplete_or_invalid_schedules(self):
        base = {"target": "example.com", "action": "block", "schedule_enabled": True, "start_time": "20:00", "end_time": "21:00"}
        for changes in (
            {"schedule_days": []},
            {"schedule_days": ["mon", "mon"]},
            {"schedule_days": ["funday"]},
            {"schedule_days": ["mon"], "start_time": "24:00"},
            {"schedule_days": ["mon"], "start_time": "20:00", "end_time": "20:00"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                server.normalize_rule({**base, **changes})

    def test_rejects_non_object_rule(self):
        with self.assertRaises(ValueError):
            server.normalize_rule("example.com")

    def test_adguard_export_includes_static_domain_rules_only(self):
        content = server.render_adguard_filter([
            {"rule_type": "domain", "target": "blocked.example", "action": "block", "schedule_enabled": 0},
            {"rule_type": "domain", "target": "allowed.example", "action": "allow", "schedule_enabled": 0},
            {"rule_type": "domain", "target": "scheduled.example", "action": "block", "schedule_enabled": 1},
            {"rule_type": "ip", "target": "192.0.2.0/24", "action": "block", "schedule_enabled": 0},
        ])
        self.assertIn("||blocked.example^", content)
        self.assertIn("@@||allowed.example^", content)
        self.assertNotIn("scheduled.example", content)
        self.assertNotIn("192.0.2.0", content)

    def test_adguard_merge_preserves_unmanaged_and_replaces_managed_section(self):
        merged = server.merge_adguard_rules(["||custom.example^", server.AGH_BEGIN, "||old.example^", server.AGH_END], ["||new.example^"])
        self.assertEqual(merged, ["||custom.example^", server.AGH_BEGIN, "||new.example^", server.AGH_END])

    def test_adguard_merge_rejects_malformed_markers(self):
        with self.assertRaises(ValueError):
            server.merge_adguard_rules([server.AGH_BEGIN, "||custom.example^"], [])

    def test_adguard_config_requires_credentials_and_secure_remote_url(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(server.adguard_config())
        with patch.dict("os.environ", {"KIRA_ADGUARD_URL":"http://agh.example", "KIRA_ADGUARD_USERNAME":"kira", "KIRA_ADGUARD_PASSWORD":"secret"}, clear=True):
            self.assertIsNone(server.adguard_config())
        with patch.dict("os.environ", {"KIRA_ADGUARD_URL":"https://agh.example", "KIRA_ADGUARD_USERNAME":"kira", "KIRA_ADGUARD_PASSWORD":"secret"}, clear=True):
            self.assertEqual(server.adguard_config(), ("https://agh.example", "kira", "secret"))

    def test_adguard_request_uses_json_body_and_basic_auth(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b"{}"
        with patch.object(server, "urlopen", return_value=Response()) as open_mock:
            server.adguard_request(("http://localhost:3000", "u", "p"), "/control/filtering/set_rules", {"rules": ["||example.com^"]})
        request = open_mock.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertTrue(request.get_header("Authorization").startswith("Basic "))

    def test_adguard_schedule_evaluates_regular_windows_and_weekdays(self):
        rule = {"rule_type":"domain", "target":"scheduled.example", "action":"block", "schedule_enabled":1, "schedule_days":"mon,wed", "start_time":"21:00", "end_time":"22:00"}
        self.assertTrue(server.schedule_is_active(rule, datetime(2026, 12, 14, 21, 30)))
        self.assertFalse(server.schedule_is_active(rule, datetime(2026, 12, 15, 21, 30)))
        self.assertFalse(server.schedule_is_active(rule, datetime(2026, 12, 14, 22, 0)))

    def test_adguard_schedule_handles_overnight_windows_from_selected_start_day(self):
        rule = {"rule_type":"domain", "target":"night.example", "action":"allow", "schedule_enabled":1, "schedule_days":"mon", "start_time":"21:00", "end_time":"07:00"}
        self.assertTrue(server.schedule_is_active(rule, datetime(2026, 12, 14, 23, 0)))
        self.assertTrue(server.schedule_is_active(rule, datetime(2026, 12, 15, 6, 59)))
        self.assertFalse(server.schedule_is_active(rule, datetime(2026, 12, 15, 7, 0)))
        self.assertFalse(server.schedule_is_active(rule, datetime(2026, 12, 16, 6, 0)))

    def test_active_adguard_render_omits_inactive_schedules_and_ip(self):
        rules = [
            {"rule_type":"domain", "target":"always.example", "action":"block", "schedule_enabled":0, "schedule_days":"", "start_time":"", "end_time":""},
            {"rule_type":"domain", "target":"scheduled.example", "action":"allow", "schedule_enabled":1, "schedule_days":"mon", "start_time":"20:00", "end_time":"21:00"},
            {"rule_type":"ip", "target":"192.0.2.1", "action":"block", "schedule_enabled":0, "schedule_days":"", "start_time":"", "end_time":""},
        ]
        self.assertEqual(server.render_active_adguard_rules(rules, datetime(2026, 12, 14, 20, 30)), ["||always.example^", "@@||scheduled.example^"])


class DatabaseMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.original_db = server.DB
        server.DB = Path(self.tempdir.name) / "kira.sqlite3"

    def tearDown(self):
        server.DB = self.original_db
        self.tempdir.cleanup()

    def test_creates_current_schema(self):
        with server.database() as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(rules)")}
        self.assertIn("rule_type", columns)
        self.assertIn("schedule_days", columns)

    def test_migrates_v01_domain_rules(self):
        db = sqlite3.connect(server.DB)
        db.execute("CREATE TABLE rules (id INTEGER PRIMARY KEY, domain TEXT NOT NULL UNIQUE, action TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        db.execute("INSERT INTO rules(domain,action,note) VALUES('example.com','block','legacy rule')")
        db.commit()
        db.close()

        with server.database() as db:
            row = db.execute("SELECT rule_type,target,action,note,schedule_enabled FROM rules").fetchone()
        self.assertEqual(tuple(row), ("domain", "example.com", "block", "legacy rule", 0))


if __name__ == "__main__":
    unittest.main()
