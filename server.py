"""Loopback-only local API and production static-file server for KIRA."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import unquote, urlparse
import json
import os
import re
import sqlite3
import base64
import threading
import time
from datetime import datetime, time as wall_time
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("KIRA_DB_PATH", str(ROOT / "kira.sqlite3"))).expanduser()
HOST, PORT = "127.0.0.1", 8765
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
AGH_BEGIN = "# KIRA managed rules BEGIN"
AGH_END = "# KIRA managed rules END"
ADGUARD_SYNC_LOCK = threading.Lock()

def adguard_config():
    url = os.environ.get("KIRA_ADGUARD_URL", "").strip().rstrip("/")
    username = os.environ.get("KIRA_ADGUARD_USERNAME", "")
    password = os.environ.get("KIRA_ADGUARD_PASSWORD", "")
    if not url or not username or not password:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        return None
    return url, username, password

def merge_adguard_rules(existing, managed):
    if not isinstance(existing, list) or any(not isinstance(line, str) for line in existing):
        raise ValueError("AdGuard Home returned an invalid rule list")
    begins = [i for i, line in enumerate(existing) if line == AGH_BEGIN]
    ends = [i for i, line in enumerate(existing) if line == AGH_END]
    if len(begins) != len(ends) or len(begins) > 1 or (begins and begins[0] >= ends[0]):
        raise ValueError("KIRA markers in AdGuard Home rules are malformed; no changes made")
    if begins:
        existing = existing[:begins[0]] + existing[ends[0] + 1:]
    return existing + [AGH_BEGIN, *managed, AGH_END]

def schedule_is_active(rule, now):
    if not rule["schedule_enabled"]:
        return True
    days = rule["schedule_days"].split(",") if isinstance(rule["schedule_days"], str) else rule["schedule_days"]
    start = wall_time.fromisoformat(rule["start_time"])
    end = wall_time.fromisoformat(rule["end_time"])
    current = now.timetz().replace(tzinfo=None)
    weekday = now.weekday()
    if start < end:
        return DAYS[weekday] in days and start <= current < end
    if current >= start:
        return DAYS[weekday] in days
    previous_day = DAYS[(weekday - 1) % 7]
    return current < end and previous_day in days

def render_active_adguard_rules(rules, now=None):
    now = now or datetime.now()
    lines = []
    for row in rules:
        item = dict(row)
        if item["rule_type"] != "domain" or not schedule_is_active(item, now):
            continue
        prefix = "@@" if item["action"] == "allow" else ""
        lines.append(f"{prefix}||{item['target']}^")
    return lines

def adguard_request(config, path, payload=None):
    url, username, password = config
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    data = json.dumps(payload).encode() if payload is not None else None
    request = Request(url + path, data=data, headers={"Authorization": f"Basic {token}", "Accept": "application/json", **({"Content-Type": "application/json"} if data else {})}, method="POST" if data else "GET")
    with urlopen(request, timeout=8) as response:
        return json.loads(response.read())

def sync_adguard_rules():
    config = adguard_config()
    if config is None:
        raise RuntimeError("AdGuard Home is not configured")
    with ADGUARD_SYNC_LOCK:
        with database() as db:
            rows = list(db.execute("SELECT rule_type,target,action,schedule_enabled,schedule_days,start_time,end_time FROM rules ORDER BY target"))
        managed = render_active_adguard_rules(rows)
        status = adguard_request(config, "/control/filtering/status")
        merged = merge_adguard_rules(status.get("user_rules"), managed)
        if merged != status["user_rules"]:
            adguard_request(config, "/control/filtering/set_rules", {"rules": merged})
        return {"synced": len(managed), "preserved": len(merged) - len(managed) - 2}

def adguard_scheduler():
    while True:
        if os.environ.get("KIRA_ADGUARD_AUTO_SYNC", "").strip().lower() in ("1", "true", "yes") and adguard_config():
            try:
                sync_adguard_rules()
            except Exception as error:
                print(f"AdGuard scheduled sync failed: {error}")
        time.sleep(60)

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        address TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        device_type TEXT NOT NULL DEFAULT 'other',
        profile TEXT NOT NULL DEFAULT 'Home',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS devices_address_unique ON devices(address) WHERE address != ''")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS devices_mac_unique ON devices(mac) WHERE mac != ''")
    cols = {r[1] for r in db.execute("PRAGMA table_info(rules)")}
    if cols and "rule_type" not in cols:
        # Preserve rules created by the v0.1 dashboard during the schema upgrade.
        db.execute("ALTER TABLE rules RENAME TO rules_legacy")
        cols = set()
    if not cols:
        db.execute("""CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY,
            rule_type TEXT NOT NULL CHECK(rule_type IN ('domain','ip')),
            target TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('block','allow')),
            note TEXT NOT NULL DEFAULT '',
            schedule_enabled INTEGER NOT NULL DEFAULT 0 CHECK(schedule_enabled IN (0,1)),
            schedule_days TEXT NOT NULL DEFAULT '',
            start_time TEXT NOT NULL DEFAULT '',
            end_time TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(rule_type,target)
        )""")
        legacy = {r[1] for r in db.execute("PRAGMA table_info(rules_legacy)")} if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rules_legacy'").fetchone() else set()
        if legacy:
            for row in db.execute("SELECT domain,action,note FROM rules_legacy"):
                db.execute("INSERT OR IGNORE INTO rules(rule_type,target,action,note) VALUES('domain',?,?,?)", (row[0], row[1], row[2]))
            db.execute("DROP TABLE rules_legacy")
    return db

@contextmanager
def database():
    db = connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

def normalize_rule(item):
    if not isinstance(item, dict):
        raise ValueError("Each rule must be a JSON object")
    kind = item.get("rule_type", "domain")
    target = str(item.get("target", item.get("domain", ""))).strip().lower().rstrip(".")
    action = item.get("action")
    note = str(item.get("note", "")).strip()[:240]
    if kind not in ("domain", "ip"):
        raise ValueError("Rule type must be domain or IP")
    if action not in ("block", "allow"):
        raise ValueError("Action must be block or allow")
    if kind == "domain":
        if not DOMAIN_RE.fullmatch(target):
            raise ValueError("Enter a valid domain, such as example.com")
    else:
        if "/" in target:
            target = str(ip_network(target, strict=False))
        else:
            target = str(ip_address(target))

    enabled = item.get("schedule_enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("Schedule enabled must be true or false")
    days = item.get("schedule_days", []) if enabled else []
    if not isinstance(days, list) or any(day not in DAYS for day in days) or len(set(days)) != len(days):
        raise ValueError("Choose valid, non-duplicate schedule days")
    if enabled and not days:
        raise ValueError("Choose at least one schedule day")
    start = str(item.get("start_time", "")) if enabled else ""
    end = str(item.get("end_time", "")) if enabled else ""
    if enabled and (not TIME_RE.fullmatch(start) or not TIME_RE.fullmatch(end) or start == end):
        raise ValueError("Choose two different valid times (24-hour format)")
    return (kind, target, action, note, int(enabled), ",".join(d for d in DAYS if d in days), start, end)

def normalize_device(item):
    if not isinstance(item, dict):
        raise ValueError("Each device must be a JSON object")
    name = str(item.get("name", "")).strip()
    if not name or len(name) > 80:
        raise ValueError("Device name is required and must be 80 characters or fewer")
    address = str(item.get("address", "")).strip()
    if address:
        try:
            address = str(ip_address(address))
        except ValueError as error:
            raise ValueError("Enter a valid IPv4 or IPv6 address") from error
    mac = str(item.get("mac", "")).strip().lower().replace("-", ":")
    if mac and not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("Enter a MAC address in the format 00:11:22:33:44:55")
    device_type = item.get("device_type", "other")
    if device_type not in ("phone", "computer", "console", "tv", "tablet", "iot", "other"):
        raise ValueError("Choose a supported device type")
    profile = str(item.get("profile", "Home")).strip()
    if not profile or len(profile) > 60:
        raise ValueError("Profile is required and must be 60 characters or fewer")
    note = str(item.get("note", "")).strip()[:240]
    return (name, address, mac, device_type, profile, note)

def public_rule(row):
    data = dict(row)
    data["schedule_enabled"] = bool(data["schedule_enabled"])
    data["schedule_days"] = data["schedule_days"].split(",") if data["schedule_days"] else []
    return data

def render_adguard_filter(rules):
    """Export only always-active domain rules as AdGuard-compatible filter rules."""
    lines = [
        "! Title: KIRA domain rules",
        "! Static export. Scheduled rules and IP rules are omitted.",
        "",
    ]
    for rule in rules:
        item = dict(rule)
        if item["rule_type"] != "domain" or item["schedule_enabled"]:
            continue
        prefix = "@@" if item["action"] == "allow" else ""
        lines.append(f"{prefix}||{item['target']}^")
    return "\n".join(lines).rstrip() + "\n"

class Handler(BaseHTTPRequestHandler):
    server_version = "KIRA-Local/0.2"

    def send_json(self, value, status=200):
        data = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size > 65536:
                raise ValueError("Request is too large")
            return json.loads(self.rfile.read(size) or b"{}")
        except (ValueError, json.JSONDecodeError) as e:
            raise ValueError("Send valid JSON (maximum 64 KB)") from e

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/devices":
            with database() as db:
                rows = [dict(row) for row in db.execute("SELECT * FROM devices ORDER BY profile,name COLLATE NOCASE")]
            return self.send_json({"devices": rows})
        if path == "/api/adguard/status":
            return self.send_json({"configured": adguard_config() is not None, "automatic_sync": os.environ.get("KIRA_ADGUARD_AUTO_SYNC", "").strip().lower() in ("1", "true", "yes")})
        if path == "/api/rules":
            with database() as db:
                rows = [public_rule(r) for r in db.execute("SELECT * FROM rules ORDER BY rule_type,target")]
            return self.send_json({"rules": rows, "enforcement": "not_configured"})
        if path == "/api/health":
            return self.send_json({"status": "ok", "enforcement": "not_configured"})
        if path == "/exports/adguard-filter.txt":
            with database() as db:
                rows = list(db.execute("SELECT rule_type,target,action,schedule_enabled FROM rules ORDER BY target"))
            data = render_adguard_filter(rows).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=kira-adguard-filter.txt")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if path == "/backup":
            with database() as db:
                rows = [public_rule(r) for r in db.execute("SELECT * FROM rules ORDER BY rule_type,target")]
                devices = [dict(r) for r in db.execute("SELECT name,address,mac,device_type,profile,note FROM devices ORDER BY profile,name COLLATE NOCASE")]
            data = json.dumps({"format": "kira-config-v3", "rules": rows, "devices": devices}, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", "attachment; filename=kira-rules-backup.json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if path == "/" or path == "/index.html":
            file = ROOT / "dist" / "index.html"
            if not file.exists():
                return self.send_json({"error": "Frontend is not built. Run npm run build."}, 503)
            data = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if path.startswith("/assets/"):
            file = (ROOT / "dist" / unquote(path.lstrip("/"))).resolve()
            try:
                file.relative_to((ROOT / "dist").resolve())
                data = file.read_bytes()
            except (ValueError, OSError):
                return self.send_json({"error": "Not found"}, 404)
            mime = "text/javascript; charset=utf-8" if file.suffix == ".js" else "text/css; charset=utf-8" if file.suffix == ".css" else "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        return self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/devices":
            try:
                values = normalize_device(self.body())
                with database() as db:
                    cur = db.execute("INSERT INTO devices(name,address,mac,device_type,profile,note) VALUES(?,?,?,?,?,?)", values)
                    row = dict(db.execute("SELECT * FROM devices WHERE id=?", (cur.lastrowid,)).fetchone())
                return self.send_json(row, 201)
            except sqlite3.IntegrityError:
                return self.send_json({"error": "That IP address or MAC address is already assigned to another device"}, 409)
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
        if path == "/api/adguard/sync":
            origin = self.headers.get("Origin")
            allowed = {"http://127.0.0.1:8765", "http://localhost:8765", "http://127.0.0.1:5173", "http://localhost:5173"}
            if origin and origin not in allowed:
                return self.send_json({"error": "Cross-origin sync request rejected"}, 403)
            config = adguard_config()
            if config is None:
                return self.send_json({"error": "AdGuard Home is not configured. Set KIRA_ADGUARD_URL, KIRA_ADGUARD_USERNAME, and KIRA_ADGUARD_PASSWORD on the server."}, 503)
            try:
                return self.send_json(sync_adguard_rules())
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError) as e:
                return self.send_json({"error": f"AdGuard Home sync failed: {e}"}, 502)
        if path == "/api/rules":
            try:
                values = normalize_rule(self.body())
                with database() as db:
                    cur = db.execute("""INSERT INTO rules(rule_type,target,action,note,schedule_enabled,schedule_days,start_time,end_time)
                        VALUES(?,?,?,?,?,?,?,?)""", values)
                    row = db.execute("SELECT * FROM rules WHERE id=?", (cur.lastrowid,)).fetchone()
                return self.send_json(public_rule(row), 201)
            except sqlite3.IntegrityError:
                return self.send_json({"error": "A rule already exists for that target and type"}, 409)
            except (ValueError, TypeError) as e:
                return self.send_json({"error": str(e)}, 400)
        if path == "/api/restore":
            try:
                data = self.body()
                if data.get("format") not in ("kira-rules-v1", "kira-rules-v2", "kira-config-v3") or not isinstance(data.get("rules"), list) or len(data["rules"]) > 5000:
                    raise ValueError("Unsupported backup format or too many rules")
                clean = [normalize_rule(item) for item in data["rules"]]
                raw_devices = data.get("devices", []) if data.get("format") == "kira-config-v3" else []
                if not isinstance(raw_devices, list) or len(raw_devices) > 1000:
                    raise ValueError("Invalid device list or too many devices")
                clean_devices = [normalize_device(item) for item in raw_devices]
                with database() as db:
                    db.execute("DELETE FROM rules")
                    db.executemany("""INSERT INTO rules(rule_type,target,action,note,schedule_enabled,schedule_days,start_time,end_time)
                        VALUES(?,?,?,?,?,?,?,?)""", clean)
                    db.execute("DELETE FROM devices")
                    db.executemany("INSERT INTO devices(name,address,mac,device_type,profile,note) VALUES(?,?,?,?,?,?)", clean_devices)
                return self.send_json({"restored": len(clean), "devices_restored": len(clean_devices)})
            except (ValueError, TypeError, AttributeError, sqlite3.IntegrityError) as e:
                return self.send_json({"error": str(e)}, 400)
        return self.send_json({"error": "Not found"}, 404)

    def do_PUT(self):
        match = re.fullmatch(r"/api/devices/(\d+)", urlparse(self.path).path)
        if not match:
            return self.send_json({"error": "Not found"}, 404)
        try:
            values = normalize_device(self.body())
            with database() as db:
                cur = db.execute("UPDATE devices SET name=?,address=?,mac=?,device_type=?,profile=?,note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (*values, int(match.group(1))))
                row = db.execute("SELECT * FROM devices WHERE id=?", (int(match.group(1)),)).fetchone() if cur.rowcount else None
            return self.send_json(dict(row), 200) if row else self.send_json({"error": "Device not found"}, 404)
        except sqlite3.IntegrityError:
            return self.send_json({"error": "That IP address or MAC address is already assigned to another device"}, 409)
        except (ValueError, TypeError) as error:
            return self.send_json({"error": str(error)}, 400)

    def do_DELETE(self):
        device_match = re.fullmatch(r"/api/devices/(\d+)", urlparse(self.path).path)
        if device_match:
            with database() as db:
                cur = db.execute("DELETE FROM devices WHERE id=?", (int(device_match.group(1)),))
            return self.send_json({"deleted": cur.rowcount == 1}, 200 if cur.rowcount else 404)
        match = re.fullmatch(r"/api/rules/(\d+)", urlparse(self.path).path)
        if not match:
            return self.send_json({"error": "Not found"}, 404)
        with database() as db:
            cur = db.execute("DELETE FROM rules WHERE id=?", (int(match.group(1)),))
            deleted = cur.rowcount == 1
        return self.send_json({"deleted": deleted}, 200 if deleted else 404)

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

if __name__ == "__main__":
    with database():
        pass
    print(f"KIRA local dashboard: http://{HOST}:{PORT}")
    print("Local rule management only; no firewall or DNS enforcement is configured.")
    threading.Thread(target=adguard_scheduler, daemon=True, name="adguard-scheduler").start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
