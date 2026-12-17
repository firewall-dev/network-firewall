"""Legacy SQLite policy adapter for existing Linux gateway installations.

New backends should use a non-SQLite PolicySource; this module exists only so
existing gateway.json files that point at the old dashboard database keep
working.  Importing it is opt-in and never required by the OPNsense backend.
"""
from contextlib import closing
from pathlib import Path
import sqlite3
from urllib.parse import quote

from policy import PolicyRule, PolicySnapshot, PolicySource


class SqlitePolicySource(PolicySource):
    def __init__(self, database_path):
        path = Path(database_path)
        if not path.is_absolute():
            raise ValueError("database_path must be an absolute path")
        self.database_path = path

    def _connect(self):
        return sqlite3.connect(
            f"file:{quote(self.database_path.as_posix(), safe='/')}?mode=ro",
            uri=True,
        )

    def fetch(self):
        rules = []
        devices = []
        if not self.database_path.is_file():
            return PolicySnapshot(rules=(), devices=())
        with closing(self._connect()) as db:
            try:
                rows = db.execute(
                    "SELECT target,action,schedule_enabled,schedule_days,start_time,end_time "
                    "FROM rules WHERE rule_type='ip'"
                ).fetchall()
                rules = tuple(
                    PolicyRule(
                        rule_type="ip",
                        target=str(target),
                        action=str(action),
                        schedule_enabled=bool(enabled),
                        schedule_days=tuple(day for day in (str(days or "")).split(",") if day),
                        start_time=str(start or ""),
                        end_time=str(end or ""),
                    )
                    for target, action, enabled, days, start, end in rows
                )
            except sqlite3.OperationalError as error:
                if "no such table: rules" not in str(error):
                    raise
            try:
                rows = db.execute("SELECT id,name,address,mac,profile FROM devices").fetchall()
                devices = tuple(
                    {
                        "id": int(device_id),
                        "name": name,
                        "address": address,
                        "mac": mac,
                        "profile": profile,
                    }
                    for device_id, name, address, mac, profile in rows
                )
            except sqlite3.OperationalError as error:
                if "no such table: devices" not in str(error):
                    raise
        return PolicySnapshot(rules=rules, devices=devices)
