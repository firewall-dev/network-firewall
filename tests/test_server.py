import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from datetime import datetime
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import json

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

    def test_normalizes_device_network_identifiers_and_profile(self):
        self.assertEqual(server.normalize_device({"name":"  Family TV ","address":"192.168.1.2","mac":"AA-BB-CC-DD-EE-FF","device_type":"tv","profile":"Kids"}), ("Family TV", "192.168.1.2", "aa:bb:cc:dd:ee:ff", "tv", "Kids", ""))

    def test_device_validation_rejects_invalid_ip_mac_type_and_empty_profile(self):
        for changes in ({"address":"999.1.1.1"},{"mac":"not-a-mac"},{"device_type":"unknown"},{"profile":"  "}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                server.normalize_device({"name":"Device", **changes})

    def test_profile_policy_validation_requires_boolean_flags(self):
        self.assertEqual(server.normalize_profile({"name":"Kids", "parental_filtering":True, "blocked_services":["youtube"]}), ("Kids", 1, 0, 0, '["youtube"]'))
        with self.assertRaises(ValueError):
            server.normalize_profile({"name":"Kids", "safe_search":"yes"})
        with self.assertRaises(ValueError):
            server.normalize_profile({"name":"Kids", "blocked_services":["youtube", "youtube"]})

    def test_adguard_profile_services_override_global_only_when_selected(self):
        profile = {"name":"Kids","parental_filtering":0,"safe_search":0,"safe_browsing":0,"blocked_services":"[\"youtube\",\"tiktok\"]"}
        settings = server.adguard_client_profile(profile)
        self.assertFalse(settings["use_global_blocked_services"])
        self.assertEqual(settings["blocked_services"], ["youtube", "tiktok"])
        profile["blocked_services"] = "[]"
        self.assertTrue(server.adguard_client_profile(profile)["use_global_blocked_services"])

    def test_normalizes_adguard_service_catalog_and_groups(self):
        result = server.normalize_blocked_service_catalog({"blocked_services":[{"id":"youtube","name":"YouTube","group_id":"video","rules":[]},{"id":"youtube","name":"Duplicate"}],"groups":[{"id":"video","name":"Video platforms"}]})
        self.assertEqual(result, [{"id":"youtube","name":"YouTube","group_id":"video","group_name":"Video platforms"}])

    def test_adguard_profile_client_creation_and_safe_owned_update(self):
        device = {"id":9,"name":"Tablet","address":"192.168.1.9","mac":"aa:bb:cc:dd:ee:ff","profile":"Kids"}
        profile = {"name":"Kids","parental_filtering":1,"safe_search":1,"safe_browsing":1}
        actions, conflicts = server.reconcile_adguard_clients([device], [profile], [])
        self.assertFalse(conflicts)
        self.assertEqual(actions[0][0], "add")
        self.assertEqual(actions[0][3]["ids"], ["192.168.1.9", "aa:bb:cc:dd:ee:ff"])
        self.assertTrue(actions[0][3]["parental_enabled"])
        self.assertTrue(actions[0][3]["safe_search"]["youtube"])

        owned = {"name":"KIRA managed: Tablet [9]", "ids":["192.168.1.9", "aa:bb:cc:dd:ee:ff"], "upstreams":["1.1.1.1"], "ignore_querylog":True}
        linked = {**device, "adguard_client_name":owned["name"]}
        actions, conflicts = server.reconcile_adguard_clients([linked], [profile], [owned])
        self.assertFalse(conflicts)
        self.assertEqual(actions[0][0], "update")
        self.assertEqual(actions[0][3]["upstreams"], ["1.1.1.1"])
        self.assertTrue(actions[0][3]["ignore_querylog"])

    def test_adguard_profile_sync_refuses_to_take_over_existing_unmanaged_client(self):
        device = {"id":1,"name":"Laptop","address":"192.168.1.10","mac":"","profile":"Home","adguard_client_name":""}
        profile = {"name":"Home","parental_filtering":0,"safe_search":0,"safe_browsing":0}
        existing = [{"name":"Manually configured laptop", "ids":["192.168.1.10"]}]
        actions, conflicts = server.reconcile_adguard_clients([device], [profile], existing)
        self.assertEqual(actions, [])
        self.assertEqual(conflicts[0]["device"], "Laptop")

    def test_activity_normalization_maps_devices_and_marks_blocked_reasons(self):
        stats = {"num_dns_queries":100,"num_blocked_filtering":12,"num_replaced_safebrowsing":2,"num_replaced_parental":3,"avg_processing_time":0.012,"time_units":"hours","dns_queries":[10,20],"blocked_filtering":[1,2],"top_clients":[{"domain_or_ip":"192.168.1.4","count":15}],"top_queried_domains":[{"domain_or_ip":"video.example","count":40}],"top_blocked_domains":[{"domain_or_ip":"tracker.example","count":7}]}
        querylog = {"data":[
            {"time":"2026-12-15T12:00:00Z","question":{"name":"tracker.example"},"client":"192.168.1.4","reason":"FilteredBlackList","status":"NXDOMAIN"},
            {"time":"2026-12-15T12:01:00Z","question":{"unicode_name":"example.org"},"client":"192.168.1.8","reason":"NotFilteredNotFound","status":"NOERROR"},
        ]}
        devices = [{"name":"Family TV","address":"192.168.1.4","adguard_client_name":"KIRA managed: Family TV [1]"}]
        result = server.normalize_activity(stats, querylog, {"enabled":True}, devices)
        self.assertEqual(result["summary"]["blocked_total"], 17)
        self.assertEqual(result["summary"]["avg_processing_time_ms"], 12.0)
        self.assertEqual(result["top_clients"][0]["name"], "Family TV")
        self.assertEqual(result["requests"][0]["client"], "Family TV")
        self.assertTrue(result["requests"][0]["blocked"])
        self.assertFalse(result["requests"][1]["blocked"])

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
            device_columns = {row[1] for row in db.execute("PRAGMA table_info(devices)")}
        self.assertIn("rule_type", columns)
        self.assertIn("schedule_days", columns)
        self.assertIn("profile", device_columns)

    def test_migrates_v01_domain_rules(self):
        db = sqlite3.connect(server.DB)
        db.execute("CREATE TABLE rules (id INTEGER PRIMARY KEY, domain TEXT NOT NULL UNIQUE, action TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        db.execute("INSERT INTO rules(domain,action,note) VALUES('example.com','block','legacy rule')")
        db.commit()
        db.close()

        with server.database() as db:
            row = db.execute("SELECT rule_type,target,action,note,schedule_enabled FROM rules").fetchone()
        self.assertEqual(tuple(row), ("domain", "example.com", "block", "legacy rule", 0))


class DeviceApiTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.original_db = server.DB
        server.DB = Path(self.tempdir.name) / "kira.sqlite3"
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.thread = Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        server.DB = self.original_db
        self.tempdir.cleanup()

    def request(self, path, method="GET", payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(self.base + path, data=data, method=method, headers={"Content-Type":"application/json"} if data else {})
        try:
            with urlopen(request) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            with error:
                return error.code, json.loads(error.read())

    def test_device_crud_and_duplicate_address_rejection(self):
        payload = {"name":"Family tablet", "address":"192.168.1.42", "mac":"AA-BB-CC-DD-EE-FF", "device_type":"tablet", "profile":"Kids"}
        status, created = self.request("/api/devices", "POST", payload)
        self.assertEqual(status, 201)
        device_id = created["id"]
        self.assertEqual(created["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(self.request("/api/devices", "POST", {**payload, "name":"Duplicate"})[0], 409)
        updated = self.request(f"/api/devices/{device_id}", "PUT", {**payload, "name":"Updated tablet", "profile":"Home"})
        self.assertEqual(updated[1]["name"], "Updated tablet")
        self.assertEqual(self.request("/api/devices")[1]["devices"][0]["profile"], "Home")
        self.assertEqual(self.request(f"/api/devices/{device_id}", "DELETE")[1]["deleted"], True)
        self.assertEqual(self.request(f"/api/devices/{device_id}", "DELETE")[0], 404)

    def test_v5_backup_round_trips_devices_profiles_and_services(self):
        self.request("/api/devices", "POST", {"name":"Living room TV", "device_type":"tv", "profile":"Home"})
        backup = self.request("/backup")[1]
        self.assertEqual(backup["format"], "kira-config-v5")
        self.assertEqual(backup["devices"][0]["name"], "Living room TV")
        self.assertEqual(self.request("/api/restore", "POST", backup)[1]["devices_restored"], 1)
        self.assertEqual(self.request("/api/profiles")[1]["profiles"][0]["name"], "Home")
        old_backup = {"format":"kira-rules-v2", "rules":[]}
        self.assertEqual(self.request("/api/restore", "POST", old_backup)[1]["devices_restored"], 0)
        self.assertEqual(self.request("/api/devices")[1]["devices"], [])

    def test_profile_api_manages_settings_and_protects_assigned_profiles(self):
        status, profile = self.request("/api/profiles", "POST", {"name":"Kids", "parental_filtering":True, "blocked_services":["youtube"]})
        self.assertEqual(status, 201)
        self.assertTrue(profile["parental_filtering"])
        self.assertEqual(profile["blocked_services"], ["youtube"])
        self.request("/api/devices", "POST", {"name":"Phone", "device_type":"phone", "profile":"Kids"})
        update = self.request("/api/profiles/Kids", "PUT", {"safe_search":True, "safe_browsing":True, "blocked_services":["youtube", "tiktok"]})
        self.assertTrue(update[1]["safe_search"])
        self.assertEqual(update[1]["blocked_services"], ["tiktok", "youtube"])
        self.assertEqual(self.request("/api/profiles/Kids", "DELETE")[0], 409)
        self.assertEqual(self.request("/api/profiles/Home", "DELETE")[0], 400)

    def test_profile_sync_creates_then_updates_only_its_linked_adguard_client(self):
        self.request("/api/profiles", "POST", {"name":"Kids", "parental_filtering":True, "safe_search":True})
        _, device = self.request("/api/devices", "POST", {"name":"Kids tablet", "address":"192.168.1.80", "mac":"00:11:22:33:44:80", "device_type":"tablet", "profile":"Kids"})
        remote_clients = []
        calls = []
        def fake_request(config, path, payload=None):
            calls.append((path, payload))
            if path == "/control/clients":
                return {"clients": list(remote_clients)}
            if path == "/control/clients/add":
                remote_clients.append(dict(payload))
            if path == "/control/clients/update":
                previous = next(client for client in remote_clients if client["name"] == payload["name"])
                previous.update(payload["data"])
            return {}
        with patch.object(server, "adguard_config", return_value=("https://agh.example", "user", "pass")), patch.object(server, "adguard_request", side_effect=fake_request):
            created = server.sync_adguard_clients()
            self.assertEqual(created["added"], 1)
            with server.database() as db:
                linked_name = db.execute("SELECT adguard_client_name FROM devices WHERE id=?", (device["id"],)).fetchone()[0]
            self.assertEqual(linked_name, remote_clients[0]["name"])
            updated = server.sync_adguard_clients()
        self.assertEqual(updated["updated"], 1)
        self.assertEqual(sum(path == "/control/clients/add" for path, _ in calls), 1)
        self.assertEqual(sum(path == "/control/clients/update" for path, _ in calls), 1)

    def test_monitoring_api_reads_only_stats_and_querylog(self):
        stats = {"num_dns_queries":8,"num_blocked_filtering":1,"top_clients":[],"top_queried_domains":[],"top_blocked_domains":[]}
        querylog = {"data":[{"question":{"name":"ads.example"},"client":"192.168.1.2","reason":"FilteredBlackList","time":"2026-12-15T12:00:00Z"}]}
        responses = {"/control/stats":stats,"/control/querylog?limit=100":querylog,"/control/querylog/config":{"enabled":True}}
        paths=[]
        def fake_request(config,path,payload=None):
            paths.append(path)
            return responses[path]
        with patch.object(server, "adguard_config", return_value=("https://agh.example", "user", "pass")), patch.object(server, "adguard_request", side_effect=fake_request):
            status, activity = self.request("/api/adguard/activity")
        self.assertEqual(status, 200)
        self.assertEqual(activity["summary"]["num_dns_queries"], 8)
        self.assertTrue(activity["requests"][0]["blocked"])
        self.assertEqual(paths, ["/control/stats", "/control/querylog?limit=100", "/control/querylog/config"])


if __name__ == "__main__":
    unittest.main()
