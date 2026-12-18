"""Loopback-only local API and production static-file server for KIRA."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse
import json
import os
import re
import sqlite3
import base64
import threading
import time
from datetime import datetime, time as wall_time, timezone
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("KIRA_DB_PATH", str(ROOT / "kira.sqlite3"))).expanduser()
GATEWAY_STATUS = Path(os.environ.get("KIRA_GATEWAY_STATUS_PATH", "/run/kira/gateway-status.json"))
GATEWAY_LEASES = Path(os.environ.get("KIRA_GATEWAY_LEASES_PATH", "/var/lib/misc/kira-dnsmasq.leases"))
GATEWAY_TRAFFIC_DB = Path(os.environ.get("KIRA_GATEWAY_TRAFFIC_PATH", "/var/lib/kira/gateway-traffic.sqlite3"))
HOST, PORT = "127.0.0.1", 8765
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
AGH_BEGIN = "# KIRA managed rules BEGIN"
AGH_END = "# KIRA managed rules END"
ADGUARD_SYNC_LOCK = threading.Lock()
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
AGENT_CAPABILITY_LIMIT = 50
AGENT_LAN_SCOPED_CAPABILITIES = ("routing_nat", "dhcp_reservations")
DEFAULT_AGENT_STALE_SECONDS = 300
DEFAULT_LAN_ID = "default"

def gateway_runtime_status():
    unavailable = {"available": False, "active": False, "stale": False}
    try:
        with GATEWAY_STATUS.open(encoding="utf-8") as source:
            status = json.load(source)
        if not isinstance(status, dict) or not isinstance(status.get("last_updated"), str):
            return unavailable
        updated = datetime.fromisoformat(status["last_updated"])
        age = (datetime.now().astimezone() - updated.astimezone()).total_seconds()
        status["stale"] = bool(status.get("active")) and age > 150
        if status["stale"]:
            status["active"] = False
        return status
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return unavailable

def gateway_dhcp_clients():
    if not GATEWAY_LEASES.is_file():
        return {"available": False, "clients": []}
    if GATEWAY_LEASES.stat().st_size > 1_048_576:
        return {"available": False, "clients": [], "error": "DHCP lease file is too large"}
    with database() as db:
        devices = [dict(row) for row in db.execute("SELECT name,address,mac,profile FROM devices")]
    by_mac = {row["mac"].lower().replace("-", ":"): row for row in devices if row["mac"]}
    by_ip = {row["address"]: row for row in devices if row["address"]}
    runtime = gateway_runtime_status()
    traffic_by_ip = {device.get("address"): device for device in runtime.get("devices", [])} if runtime.get("active") else {}
    clients = []
    now = time.time()
    try:
        with GATEWAY_LEASES.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                if len(clients) >= 1000:
                    break
                fields = line.split(maxsplit=4)
                if len(fields) < 4:
                    continue
                try:
                    expires = int(fields[0])
                    mac = fields[1].lower().replace("-", ":")
                    address = str(ip_address(fields[2]))
                except (ValueError, TypeError):
                    continue
                if ip_address(address).version != 4 or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                    continue
                if expires not in (0, 0x7FFFFFFF) and expires <= now:
                    continue
                device = by_mac.get(mac) or by_ip.get(address) or {}
                traffic = traffic_by_ip.get(address)
                hostname = fields[3] if fields[3] not in ("*", "-") else ""
                clients.append({
                    "address": address,
                    "mac": mac,
                    "hostname": hostname[:255],
                    "expires_at": "Static" if expires in (0, 0x7FFFFFFF) else datetime.fromtimestamp(expires).astimezone().isoformat(timespec="minutes"),
                    "device_name": device.get("name", ""),
                    "profile": device.get("profile", ""),
                    "traffic": {"upload": traffic.get("upload"), "download": traffic.get("download")} if traffic else None,
                })
    except OSError:
        return {"available": False, "clients": []}
    clients.sort(key=lambda client: (client["device_name"] or client["hostname"] or client["address"]).casefold())
    return {"available": True, "clients": clients}

def gateway_traffic_history(range_name="24h", device_id=None, now=None):
    ranges = {"24h": 24 * 3600, "7d": 7 * 86400, "30d": 30 * 86400}
    if range_name not in ranges:
        raise ValueError("range must be 24h, 7d, or 30d")
    if not GATEWAY_TRAFFIC_DB.is_file():
        return {"available": False, "range": range_name, "devices": [], "samples": []}
    now = int(time.time() if now is None else now)
    duration = ranges[range_name]
    interval = 300 if range_name == "24h" else 3600
    start = now - duration
    start_bucket = start // interval * interval
    end_bucket = now // interval * interval
    uri = "file:" + quote(str(GATEWAY_TRAFFIC_DB.resolve()).replace("\\", "/"), safe="/:\\") + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=2) as db:
        db.row_factory = sqlite3.Row
        devices = [dict(row) for row in db.execute("""
            SELECT d.device_id AS id,d.name,d.profile,d.address,d.mac,
              COALESCE(SUM(s.upload_bytes),0) AS upload_bytes,
              COALESCE(SUM(s.download_bytes),0) AS download_bytes
            FROM traffic_devices d LEFT JOIN traffic_samples s
            ON s.device_id=d.device_id AND s.bucket_start>=? AND s.bucket_start<=?
            GROUP BY d.device_id,d.name,d.profile,d.address,d.mac
            ORDER BY upload_bytes+download_bytes DESC,d.name COLLATE NOCASE
        """, (start_bucket, end_bucket))]
        if device_id is None:
            return {"available": True, "range": range_name, "devices": devices, "samples": []}
        selected = next((item for item in devices if item["id"] == device_id), None)
        if selected is None:
            raise KeyError("No traffic history for that device")
        rows = db.execute("""
            SELECT (bucket_start / ?)*? AS bucket,
              SUM(upload_packets) AS upload_packets,SUM(upload_bytes) AS upload_bytes,
              SUM(download_packets) AS download_packets,SUM(download_bytes) AS download_bytes
            FROM traffic_samples WHERE device_id=? AND bucket_start>=? AND bucket_start<=?
            GROUP BY bucket ORDER BY bucket
        """, (interval, interval, device_id, start_bucket, end_bucket)).fetchall()
    by_bucket = {row["bucket"]: dict(row) for row in rows}
    samples = []
    for bucket in range(start_bucket, end_bucket + 1, interval):
        row = by_bucket.get(bucket, {})
        samples.append({
            "time": datetime.fromtimestamp(bucket).astimezone().isoformat(timespec="minutes"),
            "upload_packets": row.get("upload_packets", 0), "upload_bytes": row.get("upload_bytes", 0),
            "download_packets": row.get("download_packets", 0), "download_bytes": row.get("download_bytes", 0),
        })
    return {"available": True, "range": range_name, "interval_seconds": interval,
            "device": selected, "devices": devices, "samples": samples}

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

def sync_adguard_clients():
    config = adguard_config()
    if config is None:
        raise RuntimeError("AdGuard Home is not configured")
    with ADGUARD_SYNC_LOCK:
        with database() as db:
            devices = [dict(row) for row in db.execute("SELECT * FROM devices ORDER BY id")]
            profiles = [dict(row) for row in db.execute("SELECT * FROM profiles ORDER BY name COLLATE NOCASE")]
        response = adguard_request(config, "/control/clients")
        if not isinstance(response, dict) or not isinstance(response.get("clients"), list):
            raise ValueError("AdGuard Home returned an invalid client response")
        actions, conflicts = reconcile_adguard_clients(devices, profiles, response["clients"])
        added = updated = 0
        for operation, device_id, old_name, payload in actions:
            if operation == "add":
                adguard_request(config, "/control/clients/add", payload)
                added += 1
            else:
                adguard_request(config, "/control/clients/update", {"name": old_name, "data": payload})
                updated += 1
            with database() as db:
                db.execute("UPDATE devices SET adguard_client_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (payload["name"], device_id))
        return {"added": added, "updated": updated, "conflicts": conflicts}

BLOCKED_REASONS = {"FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService"}

def stat_entries(values):
    result = []
    for item in values if isinstance(values, list) else []:
        if not isinstance(item, dict):
            continue
        name = item.get("domain_or_ip") or item.get("name") or item.get("ip")
        count = item.get("count")
        if count is None:
            count = next((value for key, value in item.items() if key != "domain_or_ip" and isinstance(value, (int, float))), 0)
        if name is not None:
            result.append({"name": str(name), "count": max(0, int(count or 0))})
    return result

def normalize_activity(stats, querylog, querylog_config, devices, fetched_at=None):
    if not isinstance(stats, dict) or not isinstance(querylog, dict) or not isinstance(querylog_config, dict):
        raise ValueError("AdGuard Home returned an invalid monitoring response")
    device_by_ip = {device["address"]: device for device in devices if device.get("address")}
    device_by_agh_name = {device["adguard_client_name"]: device for device in devices if device.get("adguard_client_name")}
    requests = []
    for item in querylog.get("data", []) if isinstance(querylog.get("data", []), list) else []:
        if not isinstance(item, dict):
            continue
        question = item.get("question") if isinstance(item.get("question"), dict) else {}
        reason = item.get("reason") or ""
        client_info = item.get("client_info") if isinstance(item.get("client_info"), dict) else {}
        device = device_by_ip.get(item.get("client", "")) or device_by_agh_name.get(client_info.get("name", ""))
        requests.append({
            "time": item.get("time", ""),
            "domain": question.get("unicode_name") or question.get("name") or "(unknown)",
            "client": device["name"] if device else client_info.get("name") or item.get("client") or "Unknown client",
            "client_ip": item.get("client", ""),
            "reason": reason,
            "status": item.get("status", ""),
            "blocked": reason in BLOCKED_REASONS,
            "service": item.get("service_name", ""),
        })
    keys = ("num_dns_queries", "num_blocked_filtering", "num_replaced_safebrowsing", "num_replaced_safesearch", "num_replaced_parental")
    summary = {key: max(0, int(stats.get(key, 0) or 0)) for key in keys}
    summary["avg_processing_time_ms"] = round(float(stats.get("avg_processing_time", 0) or 0) * 1000, 2)
    summary["blocked_total"] = summary["num_blocked_filtering"] + summary["num_replaced_safebrowsing"] + summary["num_replaced_parental"]
    return {
        "fetched_at": fetched_at or datetime.now().astimezone().isoformat(timespec="seconds"),
        "statistics_enabled": bool(stats.get("num_dns_queries") is not None),
        "querylog_enabled": bool(querylog_config.get("enabled")),
        "time_units": stats.get("time_units", "hours"),
        "summary": summary,
        "series": {"queries": stats.get("dns_queries", []), "blocked": stats.get("blocked_filtering", [])},
        "top_clients": [{"name": device_by_ip.get(entry["name"], {}).get("name", entry["name"]), "count": entry["count"]} for entry in stat_entries(stats.get("top_clients"))],
        "top_domains": stat_entries(stats.get("top_queried_domains")),
        "top_blocked_domains": stat_entries(stats.get("top_blocked_domains")),
        "requests": requests[:100],
    }

def adguard_activity():
    config = adguard_config()
    if config is None:
        raise RuntimeError("AdGuard Home is not configured")
    stats = adguard_request(config, "/control/stats")
    querylog = adguard_request(config, "/control/querylog?limit=100")
    querylog_config = adguard_request(config, "/control/querylog/config")
    with database() as db:
        devices = [dict(row) for row in db.execute("SELECT name,address,adguard_client_name FROM devices")]
    return normalize_activity(stats, querylog, querylog_config, devices)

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
    db.execute("""CREATE TABLE IF NOT EXISTS profiles (
        name TEXT PRIMARY KEY COLLATE NOCASE,
        parental_filtering INTEGER NOT NULL DEFAULT 0 CHECK(parental_filtering IN (0,1)),
        safe_search INTEGER NOT NULL DEFAULT 0 CHECK(safe_search IN (0,1)),
        safe_browsing INTEGER NOT NULL DEFAULT 0 CHECK(safe_browsing IN (0,1)),
        blocked_services TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    profile_columns = {row[1] for row in db.execute("PRAGMA table_info(profiles)")}
    if "blocked_services" not in profile_columns:
        db.execute("ALTER TABLE profiles ADD COLUMN blocked_services TEXT NOT NULL DEFAULT '[]'")
    db.execute("""CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        address TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        adguard_client_name TEXT NOT NULL DEFAULT '',
        device_type TEXT NOT NULL DEFAULT 'other',
        profile TEXT NOT NULL DEFAULT 'Home',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS devices_address_unique ON devices(address) WHERE address != ''")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS devices_mac_unique ON devices(mac) WHERE mac != ''")
    device_columns = {row[1] for row in db.execute("PRAGMA table_info(devices)")}
    if "adguard_client_name" not in device_columns:
        db.execute("ALTER TABLE devices ADD COLUMN adguard_client_name TEXT NOT NULL DEFAULT ''")
    db.execute("INSERT OR IGNORE INTO profiles(name) VALUES('Home')")
    db.execute("INSERT OR IGNORE INTO profiles(name) SELECT DISTINCT profile FROM devices")
    db.execute("""CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        backend_type TEXT NOT NULL,
        capabilities TEXT NOT NULL DEFAULT '[]',
        last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        status_payload TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS capability_owners (
        capability TEXT NOT NULL,
        lan_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(capability, lan_id)
    )""")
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

def normalize_profile(item, name=None):
    if not isinstance(item, dict):
        raise ValueError("Profile settings must be a JSON object")
    name = str(name if name is not None else item.get("name", "")).strip()
    if not name or len(name) > 60 or not re.fullmatch(r"[\w][\w .'-]*", name, flags=re.UNICODE):
        raise ValueError("Profile name is required and must be 60 characters or fewer")
    settings = tuple(item.get(field, False) for field in ("parental_filtering", "safe_search", "safe_browsing"))
    if any(not isinstance(value, bool) for value in settings):
        raise ValueError("Profile protections must be true or false")
    services = item.get("blocked_services", [])
    if not isinstance(services, list) or len(services) > 100 or any(not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", service) for service in services) or len(set(services)) != len(services):
        raise ValueError("Choose valid, unique blocked-service IDs (maximum 100)")
    return (name, *(int(value) for value in settings), json.dumps(sorted(services)))

def adguard_client_profile(profile):
    safe_search = bool(profile["safe_search"])
    blocked_services = json.loads(profile.get("blocked_services", "[]") or "[]")
    return {
        "parental_enabled": bool(profile["parental_filtering"]),
        "safebrowsing_enabled": bool(profile["safe_browsing"]),
        "safe_search": {"enabled": safe_search, **({"bing": True, "duckduckgo": True, "ecosia": True, "google": True, "pixabay": True, "yandex": True, "youtube": True} if safe_search else {})},
        "use_global_blocked_services": not bool(blocked_services),
        "blocked_services": blocked_services,
    }

def normalize_blocked_service_catalog(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("blocked_services"), list):
        raise ValueError("AdGuard Home returned an invalid blocked-service catalog")
    services, seen = [], set()
    for service in payload["blocked_services"]:
        if not isinstance(service, dict) or not isinstance(service.get("id"), str) or not service["id"] or not isinstance(service.get("name"), str):
            continue
        if service["id"] in seen:
            continue
        seen.add(service["id"])
        services.append({"id": service["id"], "name": service["name"], "group_id": service.get("group_id") or "other"})
    groups = payload.get("groups", [])
    group_names = {group["id"]: group.get("name", group["id"]) for group in groups if isinstance(group, dict) and isinstance(group.get("id"), str)} if isinstance(groups, list) else {}
    for service in services:
        service["group_name"] = group_names.get(service["group_id"], service["group_id"].replace("_", " ").title())
    return services

def build_adguard_client(device, profile):
    ids = [value for value in (device["address"], device["mac"]) if value]
    if not ids:
        raise ValueError("A device needs an IP address or MAC address before it can sync")
    return {
        "name": f"KIRA managed: {device['name']} [{device.get('id', 'new')}]",
        "ids": ids,
        "use_global_settings": False,
        "filtering_enabled": True,
        "use_global_blocked_services": True,
        **adguard_client_profile(profile),
    }

def reconcile_adguard_clients(devices, profiles, existing):
    if not isinstance(existing, list) or any(not isinstance(item, dict) for item in existing):
        raise ValueError("AdGuard Home returned an invalid client list")
    by_profile = {profile["name"].casefold(): profile for profile in profiles}
    actions, conflicts = [], []
    for device in devices:
        if not device["address"] and not device["mac"]:
            conflicts.append({"device": device["name"], "reason": "Add an IP or MAC address to sync this device"})
            continue
        identifiers = {value.casefold() for value in (device["address"], device["mac"]) if value}
        matches = []
        for client in existing:
            client_ids = client.get("ids") or []
            if not isinstance(client_ids, list) or any(not isinstance(value, str) for value in client_ids):
                raise ValueError("AdGuard Home returned a client with invalid identifiers")
            if identifiers.intersection(value.casefold() for value in client_ids):
                matches.append(client)
        if not matches and device.get("adguard_client_name"):
            matches = [client for client in existing if client.get("name") == device["adguard_client_name"]]
        if len(matches) > 1:
            conflicts.append({"device": device["name"], "reason": "Identifiers match multiple AdGuard Home clients"})
            continue
        profile = by_profile.get(device["profile"].casefold())
        if profile is None:
            conflicts.append({"device": device["name"], "reason": "The assigned profile no longer exists"})
            continue
        payload = build_adguard_client(device, profile)
        if matches:
            client = matches[0]
            if not device.get("adguard_client_name") or client.get("name") != device["adguard_client_name"]:
                conflicts.append({"device": device["name"], "reason": "Identifiers belong to an AdGuard Home client not managed by KIRA"})
                continue
            merged = dict(client)
            merged.update(payload)
            actions.append(("update", device["id"], client["name"], merged))
        else:
            actions.append(("add", device["id"], None, payload))
    return actions, conflicts

def normalize_capabilities(value):
    if not isinstance(value, list) or len(value) > AGENT_CAPABILITY_LIMIT:
        raise ValueError(f"Capabilities must be a list with no more than {AGENT_CAPABILITY_LIMIT} entries")
    cleaned = []
    for capability in value:
        if not isinstance(capability, str):
            raise ValueError("Each capability must be a string")
        capability = capability.strip()
        if not capability:
            raise ValueError("Capabilities must be non-empty strings")
        if capability in cleaned:
            raise ValueError("Duplicate capability")
        cleaned.append(capability)
    return cleaned


def normalize_agent_register(payload):
    if not isinstance(payload, dict):
        raise ValueError("Agent registration must be a JSON object")
    agent_id = str(payload.get("id", "")).strip()
    if not agent_id or len(agent_id) > 128 or not AGENT_ID_RE.fullmatch(agent_id):
        raise ValueError("Agent id is required and must be 128 characters or fewer (letters, digits, ., _, -)")
    backend_type = str(payload.get("backend_type", "")).strip()
    if not backend_type or len(backend_type) > 60:
        raise ValueError("Backend type is required and must be 60 characters or fewer")
    capabilities = normalize_capabilities(payload.get("capabilities", []))
    return agent_id, backend_type, capabilities


def parse_capability(capability):
    name, _, lan = str(capability).partition(":")
    return name.strip(), lan.strip()


def capability_key(name, lan_id=DEFAULT_LAN_ID):
    lan_id = (lan_id or "").strip() or DEFAULT_LAN_ID
    return f"{name}:{lan_id}" if lan_id != DEFAULT_LAN_ID else name


def agent_stale_seconds():
    raw = os.environ.get("KIRA_AGENT_STALE_SECONDS", "").strip()
    if not raw:
        return DEFAULT_AGENT_STALE_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_AGENT_STALE_SECONDS
    return value if value > 0 else DEFAULT_AGENT_STALE_SECONDS


def is_agent_stale(last_seen, stale_seconds=None, now=None):
    if stale_seconds is None:
        stale_seconds = agent_stale_seconds()
    if not isinstance(last_seen, str) or not last_seen.strip():
        return True
    try:
        parsed = datetime.fromisoformat(last_seen.strip().replace("Z", "+00:00"))
    except ValueError:
        return True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return (now - parsed).total_seconds() > stale_seconds


def parse_capability_override_target(raw_capability, lan_id_param=None):
    cap_name, path_lan = parse_capability(unquote(raw_capability))
    if not cap_name or len(cap_name) > 128 or any(ch.isspace() for ch in cap_name):
        raise ValueError("Capability name is required and must be 128 characters or fewer without whitespace")
    body_lan = ""
    if lan_id_param is not None:
        if not isinstance(lan_id_param, str):
            raise ValueError("lan_id must be a string")
        body_lan = lan_id_param.strip()
        if len(body_lan) > 128:
            raise ValueError("lan_id must be 128 characters or fewer")
    if path_lan and body_lan and path_lan != body_lan:
        raise ValueError("Conflicting lan_id values in path and request")
    lan_id = path_lan or body_lan or DEFAULT_LAN_ID
    return cap_name, lan_id


def require_agent_auth(handler):
    token = os.environ.get("KIRA_AGENT_TOKEN", "").strip()
    if not token:
        return None
    auth = handler.headers.get("Authorization", "")
    parts = auth.split(" ", 1)
    if len(parts) != 2 or parts[0].casefold() != "bearer":
        return {"error": "Unauthorized"}, 401
    if parts[1] != token:
        return {"error": "Unauthorized"}, 401
    return None


def _parse_agent_capabilities(raw):
    try:
        capabilities = json.loads(raw or "[]")
    except (ValueError, TypeError):
        return []
    if not isinstance(capabilities, list):
        return []
    return [cap for cap in capabilities if isinstance(cap, str) and cap.strip()]


def resolve_capability_owners(stale_seconds=None, now=None):
    if stale_seconds is None:
        stale_seconds = agent_stale_seconds()
    if now is None:
        now = datetime.now(timezone.utc)
    with database() as db:
        rows = [dict(row) for row in db.execute("SELECT id, capabilities, last_seen FROM agents ORDER BY id")]
        override_rows = [dict(row) for row in db.execute("SELECT capability, lan_id, agent_id FROM capability_owners")]
    overrides = {
        (row["capability"], (row["lan_id"] or "").strip() or DEFAULT_LAN_ID): row["agent_id"]
        for row in override_rows
    }
    all_claims = {}
    active_claims = {}
    stale_claims = {}
    for row in rows:
        agent_id = row["id"]
        stale = is_agent_stale(row.get("last_seen"), stale_seconds=stale_seconds, now=now)
        seen_pairs = set()
        for capability in _parse_agent_capabilities(row["capabilities"]):
            name, lan = parse_capability(capability)
            lan_id = lan or DEFAULT_LAN_ID
            pair = (name, lan_id)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            all_claims.setdefault(pair, []).append(agent_id)
            if stale:
                stale_claims.setdefault(pair, []).append(agent_id)
            else:
                active_claims.setdefault(pair, []).append(agent_id)
    result = {}
    for pair, agent_ids in all_claims.items():
        name, lan_id = pair
        cap_key = capability_key(name, lan_id)
        active = active_claims.get(pair, [])
        stale = stale_claims.get(pair, [])
        override_agent = overrides.get(pair)
        if override_agent is not None:
            owner = override_agent if override_agent in active else None
            conflict = False
        elif len(active) == 1:
            owner = active[0]
            conflict = False
        elif len(active) > 1:
            owner = None
            conflict = True
        else:
            owner = None
            conflict = False
        result[cap_key] = {
            "owner": owner,
            "agents": agent_ids,
            "active_agents": active,
            "stale_agents": stale,
            "conflict": conflict,
            "override": override_agent,
        }
    return result


def get_agent_assignment(agent_id, stale_seconds=None, now=None):
    with database() as db:
        row = db.execute("SELECT id, capabilities FROM agents WHERE id=?", (agent_id,)).fetchone()
    if row is None:
        return None
    owners = resolve_capability_owners(stale_seconds=stale_seconds, now=now)
    owned = []
    released = []
    conflicts = []
    seen = set()
    for capability in _parse_agent_capabilities(row["capabilities"]):
        name, lan = parse_capability(capability)
        cap_key = capability_key(name, lan or DEFAULT_LAN_ID)
        if cap_key in seen:
            continue
        seen.add(cap_key)
        entry = owners.get(cap_key)
        if entry and entry["owner"] == agent_id:
            owned.append(cap_key)
        else:
            released.append(cap_key)
            if entry and entry["conflict"]:
                conflicts.append(cap_key)
    return {
        "agent_id": agent_id,
        "owned": sorted(owned),
        "released": sorted(released),
        "conflicts": sorted(conflicts),
    }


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
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/adguard/activity":
            try:
                return self.send_json(adguard_activity())
            except RuntimeError as error:
                return self.send_json({"error": str(error)}, 503)
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError) as error:
                return self.send_json({"error": f"Could not load AdGuard Home activity: {error}"}, 502)
        if path == "/api/devices":
            with database() as db:
                rows = [dict(row) for row in db.execute("SELECT * FROM devices ORDER BY profile,name COLLATE NOCASE")]
            return self.send_json({"devices": rows})
        if path == "/api/adguard/status":
            return self.send_json({"configured": adguard_config() is not None, "automatic_sync": os.environ.get("KIRA_ADGUARD_AUTO_SYNC", "").strip().lower() in ("1", "true", "yes")})
        if path == "/api/gateway/status":
            return self.send_json(gateway_runtime_status())
        if path == "/api/gateway/policy":
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            with database() as db:
                rules = [
                    public_rule(r)
                    for r in db.execute(
                        "SELECT id, rule_type, target, action, note, schedule_enabled, schedule_days, start_time, end_time, created_at "
                        "FROM rules ORDER BY rule_type, target"
                    )
                ]
                devices = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id, name, address, mac, profile, device_type FROM devices ORDER BY id"
                    )
                ]
            return self.send_json({"rules": rules, "devices": devices})
        if path == "/api/gateway/clients":
            try:
                return self.send_json(gateway_dhcp_clients())
            except (OSError, sqlite3.Error) as error:
                return self.send_json({"error": f"Could not read KIRA gateway DHCP leases: {error}"}, 500)
        if path == "/api/gateway/traffic":
            query = parse_qs(parsed.query, keep_blank_values=True)
            range_name = query.get("range", ["24h"])[0]
            raw_device = query.get("device_id", [None])[0]
            try:
                device_id = int(raw_device) if raw_device not in (None, "") else None
                if device_id is not None and device_id < 1:
                    raise ValueError("device_id must be a positive integer")
                return self.send_json(gateway_traffic_history(range_name, device_id))
            except KeyError as error:
                return self.send_json({"error": str(error)}, 404)
            except ValueError as error:
                return self.send_json({"error": str(error)}, 400)
            except (OSError, sqlite3.Error) as error:
                return self.send_json({"error": f"Could not read gateway traffic history: {error}"}, 503)
        if path == "/api/profiles":
            with database() as db:
                rows = [dict(row) for row in db.execute("SELECT * FROM profiles ORDER BY name COLLATE NOCASE")]
            for row in rows:
                for key in ("parental_filtering", "safe_search", "safe_browsing"):
                    row[key] = bool(row[key])
                row["blocked_services"] = json.loads(row["blocked_services"] or "[]")
            return self.send_json({"profiles": rows})
        if path == "/api/adguard/blocked-services":
            config = adguard_config()
            if config is None:
                return self.send_json({"error": "AdGuard Home is not configured"}, 503)
            try:
                catalog = adguard_request(config, "/control/blocked_services/all")
                return self.send_json({"services": normalize_blocked_service_catalog(catalog)})
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError) as error:
                return self.send_json({"error": f"Could not load AdGuard Home services: {error}"}, 502)
        if path == "/api/rules":
            with database() as db:
                rows = [public_rule(r) for r in db.execute("SELECT * FROM rules ORDER BY rule_type,target")]
            return self.send_json({"rules": rows, "gateway": gateway_runtime_status()})
        if path == "/api/agents":
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            with database() as db:
                rows = [dict(row) for row in db.execute("SELECT id, backend_type, capabilities, last_seen, status_payload FROM agents ORDER BY last_seen DESC")]
            agents = []
            for row in rows:
                agents.append({
                    "id": row["id"],
                    "backend_type": row["backend_type"],
                    "capabilities": json.loads(row["capabilities"] or "[]"),
                    "last_seen": row["last_seen"],
                    "status": json.loads(row["status_payload"] or "{}"),
                })
            return self.send_json({"agents": agents})
        if path == "/api/agents/ownership":
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            return self.send_json({"ownership": resolve_capability_owners()})
        assignment_match = re.fullmatch(r"/api/agents/([A-Za-z0-9._-]+)/assignment", path)
        if assignment_match:
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            agent_id = assignment_match.group(1)
            assignment = get_agent_assignment(agent_id)
            if assignment is None:
                return self.send_json({"error": "Agent not found"}, 404)
            return self.send_json(assignment)
        if path == "/api/health":
            return self.send_json({"status": "ok", "gateway": gateway_runtime_status()})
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
                profiles = [dict(r) for r in db.execute("SELECT name,parental_filtering,safe_search,safe_browsing,blocked_services FROM profiles ORDER BY name COLLATE NOCASE")]
            for row in profiles:
                for key in ("parental_filtering", "safe_search", "safe_browsing"):
                    row[key] = bool(row[key])
                row["blocked_services"] = json.loads(row["blocked_services"] or "[]")
            data = json.dumps({"format": "kira-config-v5", "rules": rows, "devices": devices, "profiles": profiles}, indent=2).encode()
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
        if path == "/api/profiles":
            try:
                values = normalize_profile(self.body())
                with database() as db:
                    db.execute("INSERT INTO profiles(name,parental_filtering,safe_search,safe_browsing,blocked_services) VALUES(?,?,?,?,?)", values)
                return self.send_json({"name": values[0], "parental_filtering": bool(values[1]), "safe_search": bool(values[2]), "safe_browsing": bool(values[3]), "blocked_services": json.loads(values[4])}, 201)
            except sqlite3.IntegrityError:
                return self.send_json({"error": "A profile with that name already exists"}, 409)
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
        if path == "/api/adguard/profile-sync":
            origin = self.headers.get("Origin")
            allowed = {"http://127.0.0.1:8765", "http://localhost:8765", "http://127.0.0.1:5173", "http://localhost:5173"}
            if origin and origin not in allowed:
                return self.send_json({"error": "Cross-origin sync request rejected"}, 403)
            try:
                return self.send_json(sync_adguard_clients())
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError, json.JSONDecodeError, RuntimeError) as error:
                return self.send_json({"error": f"AdGuard Home profile sync failed: {error}"}, 502)
        if path == "/api/devices":
            try:
                values = normalize_device(self.body())
                with database() as db:
                    db.execute("INSERT OR IGNORE INTO profiles(name) VALUES(?)", (values[4],))
                    profile_name = db.execute("SELECT name FROM profiles WHERE name=? COLLATE NOCASE", (values[4],)).fetchone()[0]
                    values = (*values[:4], profile_name, values[5])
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
                if data.get("format") not in ("kira-rules-v1", "kira-rules-v2", "kira-config-v3", "kira-config-v4", "kira-config-v5") or not isinstance(data.get("rules"), list) or len(data["rules"]) > 5000:
                    raise ValueError("Unsupported backup format or too many rules")
                clean = [normalize_rule(item) for item in data["rules"]]
                raw_devices = data.get("devices", []) if data.get("format") in ("kira-config-v3", "kira-config-v4", "kira-config-v5") else []
                if not isinstance(raw_devices, list) or len(raw_devices) > 1000:
                    raise ValueError("Invalid device list or too many devices")
                clean_devices = [normalize_device(item) for item in raw_devices]
                raw_profiles = data.get("profiles", []) if data.get("format") in ("kira-config-v4", "kira-config-v5") else []
                if not isinstance(raw_profiles, list) or len(raw_profiles) > 1000:
                    raise ValueError("Invalid profile list or too many profiles")
                clean_profiles = [normalize_profile(item) for item in raw_profiles]
                with database() as db:
                    db.execute("DELETE FROM rules")
                    db.executemany("""INSERT INTO rules(rule_type,target,action,note,schedule_enabled,schedule_days,start_time,end_time)
                        VALUES(?,?,?,?,?,?,?,?)""", clean)
                    db.execute("DELETE FROM devices")
                    db.executemany("INSERT INTO devices(name,address,mac,device_type,profile,note) VALUES(?,?,?,?,?,?)", clean_devices)
                    db.execute("DELETE FROM profiles")
                    db.executemany("INSERT INTO profiles(name,parental_filtering,safe_search,safe_browsing,blocked_services) VALUES(?,?,?,?,?)", clean_profiles)
                    db.execute("INSERT OR IGNORE INTO profiles(name) VALUES('Home')")
                    db.execute("INSERT OR IGNORE INTO profiles(name) SELECT DISTINCT profile FROM devices")
                return self.send_json({"restored": len(clean), "devices_restored": len(clean_devices), "profiles_restored": len(clean_profiles)})
            except (ValueError, TypeError, AttributeError, sqlite3.IntegrityError) as e:
                return self.send_json({"error": str(e)}, 400)
        status_match = re.fullmatch(r"/api/agents/([A-Za-z0-9._-]+)/status", path)
        if status_match:
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            agent_id = status_match.group(1)
            try:
                payload = self.body()
                if not isinstance(payload, dict):
                    raise ValueError("Status payload must be a JSON object")
                status_payload = json.dumps(payload)
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
            with database() as db:
                cur = db.execute("UPDATE agents SET status_payload=?, last_seen=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?", (status_payload, agent_id))
            if not cur.rowcount:
                return self.send_json({"error": "Agent not found"}, 404)
            return self.send_json({"ok": True})
        if path == "/api/agents/register":
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            try:
                agent_id, backend_type, capabilities = normalize_agent_register(self.body())
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
            with database() as db:
                existing = db.execute("SELECT 1 FROM agents WHERE id=?", (agent_id,)).fetchone()
                if existing:
                    db.execute("UPDATE agents SET backend_type=?, capabilities=?, last_seen=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?", (backend_type, json.dumps(capabilities), agent_id))
                else:
                    db.execute("""INSERT INTO agents(id, backend_type, capabilities, last_seen, status_payload, created_at, updated_at)
                        VALUES(?,?,?,CURRENT_TIMESTAMP,'{}',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)""", (agent_id, backend_type, json.dumps(capabilities)))
            return self.send_json({"id": agent_id, "backend_type": backend_type, "capabilities": capabilities}, 201)
        return self.send_json({"error": "Not found"}, 404)

    def do_PUT(self):
        cap_match = re.fullmatch(r"/api/capabilities/(.+)/owner", urlparse(self.path).path)
        if cap_match:
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            try:
                payload = self.body()
                if not isinstance(payload, dict):
                    raise ValueError("Request body must be a JSON object")
                agent_id = payload.get("agent_id")
                if not isinstance(agent_id, str) or not agent_id.strip() or len(agent_id.strip()) > 128 or not AGENT_ID_RE.fullmatch(agent_id.strip()):
                    raise ValueError("agent_id is required and must be a valid agent id")
                agent_id = agent_id.strip()
                cap_name, lan_id = parse_capability_override_target(cap_match.group(1), payload.get("lan_id"))
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
            cap_key = capability_key(cap_name, lan_id)
            with database() as db:
                row = db.execute("SELECT capabilities FROM agents WHERE id=?", (agent_id,)).fetchone()
                if row is None:
                    return self.send_json({"error": "Agent not found"}, 404)
                declared = {
                    (parse_capability(cap)[0], parse_capability(cap)[1] or DEFAULT_LAN_ID)
                    for cap in _parse_agent_capabilities(row["capabilities"])
                }
                if (cap_name, lan_id) not in declared:
                    return self.send_json({"error": f"Agent '{agent_id}' does not declare capability '{cap_key}'"}, 400)
                db.execute(
                    """INSERT INTO capability_owners(capability, lan_id, agent_id, created_at, updated_at)
                       VALUES(?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
                       ON CONFLICT(capability, lan_id) DO UPDATE SET
                         agent_id=excluded.agent_id,
                         updated_at=CURRENT_TIMESTAMP""",
                    (cap_name, lan_id, agent_id),
                )
            return self.send_json({
                "capability": cap_name,
                "lan_id": lan_id,
                "agent_id": agent_id,
                "override": True,
            })
        profile_match = re.fullmatch(r"/api/profiles/(.+)", urlparse(self.path).path)
        if profile_match:
            try:
                name = unquote(profile_match.group(1))
                values = normalize_profile(self.body(), name)
                with database() as db:
                    cur = db.execute("UPDATE profiles SET parental_filtering=?,safe_search=?,safe_browsing=?,blocked_services=?,updated_at=CURRENT_TIMESTAMP WHERE name=?", (*values[1:], name))
                if not cur.rowcount:
                    return self.send_json({"error": "Profile not found"}, 404)
                return self.send_json({"name": values[0], "parental_filtering": bool(values[1]), "safe_search": bool(values[2]), "safe_browsing": bool(values[3]), "blocked_services": json.loads(values[4])})
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
        match = re.fullmatch(r"/api/devices/(\d+)", urlparse(self.path).path)
        if not match:
            return self.send_json({"error": "Not found"}, 404)
        try:
            values = normalize_device(self.body())
            with database() as db:
                db.execute("INSERT OR IGNORE INTO profiles(name) VALUES(?)", (values[4],))
                profile_name = db.execute("SELECT name FROM profiles WHERE name=? COLLATE NOCASE", (values[4],)).fetchone()[0]
                values = (*values[:4], profile_name, values[5])
                cur = db.execute("UPDATE devices SET name=?,address=?,mac=?,device_type=?,profile=?,note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (*values, int(match.group(1))))
                row = db.execute("SELECT * FROM devices WHERE id=?", (int(match.group(1)),)).fetchone() if cur.rowcount else None
            return self.send_json(dict(row), 200) if row else self.send_json({"error": "Device not found"}, 404)
        except sqlite3.IntegrityError:
            return self.send_json({"error": "That IP address or MAC address is already assigned to another device"}, 409)
        except (ValueError, TypeError) as error:
            return self.send_json({"error": str(error)}, 400)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        cap_match = re.fullmatch(r"/api/capabilities/(.+)/owner", parsed.path)
        if cap_match:
            auth_error = require_agent_auth(self)
            if auth_error:
                return self.send_json(*auth_error)
            query = parse_qs(parsed.query, keep_blank_values=True)
            raw_lan = query.get("lan_id", [None])[0]
            try:
                cap_name, lan_id = parse_capability_override_target(cap_match.group(1), raw_lan)
            except (ValueError, TypeError) as error:
                return self.send_json({"error": str(error)}, 400)
            with database() as db:
                cur = db.execute("DELETE FROM capability_owners WHERE capability=? AND lan_id=?", (cap_name, lan_id))
            if not cur.rowcount:
                return self.send_json({"deleted": False, "error": "Override not found"}, 404)
            return self.send_json({"deleted": True, "capability": cap_name, "lan_id": lan_id})
        profile_match = re.fullmatch(r"/api/profiles/(.+)", parsed.path)
        if profile_match:
            name = unquote(profile_match.group(1))
            if name.casefold() == "home":
                return self.send_json({"error": "The Home profile cannot be deleted"}, 400)
            with database() as db:
                used = db.execute("SELECT 1 FROM devices WHERE profile=? COLLATE NOCASE LIMIT 1", (name,)).fetchone()
                if used:
                    return self.send_json({"error": "Move or remove devices assigned to this profile first"}, 409)
                cur = db.execute("DELETE FROM profiles WHERE name=?", (name,))
            return self.send_json({"deleted": cur.rowcount == 1}, 200 if cur.rowcount else 404)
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
    print("Dashboard API bound to loopback; gateway and DNS enforcement are managed separately.")
    threading.Thread(target=adguard_scheduler, daemon=True, name="adguard-scheduler").start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
