"""Small, read-only-to-the-dashboard store for gateway traffic history."""
import os
from pathlib import Path
import sqlite3
import time

SAMPLE_SECONDS = 300
RETENTION_SECONDS = 30 * 24 * 60 * 60


def record_snapshot(database_path, session_id, devices, now=None):
    if not session_id:
        raise ValueError("Gateway session ID is required for traffic snapshots")
    now = int(now if now is not None else time.time())
    bucket = now // SAMPLE_SECONDS * SAMPLE_SECONDS
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    with sqlite3.connect(path, timeout=10) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS traffic_devices (
                device_id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                profile TEXT NOT NULL,
                address TEXT NOT NULL,
                mac TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS traffic_state (
                device_id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL,
                upload_packets INTEGER NOT NULL,
                upload_bytes INTEGER NOT NULL,
                download_packets INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS traffic_samples (
                device_id INTEGER NOT NULL,
                bucket_start INTEGER NOT NULL,
                upload_packets INTEGER NOT NULL,
                upload_bytes INTEGER NOT NULL,
                download_packets INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL,
                PRIMARY KEY(device_id, bucket_start)
            );
            CREATE INDEX IF NOT EXISTS idx_traffic_samples_bucket ON traffic_samples(bucket_start);
        """)
        for device in devices:
            device_id = int(device["id"])
            upload = device.get("upload", {})
            download = device.get("download", {})
            current = (
                max(0, int(upload.get("packets", 0))),
                max(0, int(upload.get("bytes", 0))),
                max(0, int(download.get("packets", 0))),
                max(0, int(download.get("bytes", 0))),
            )
            previous = db.execute(
                "SELECT session_id,upload_packets,upload_bytes,download_packets,download_bytes FROM traffic_state WHERE device_id=?",
                (device_id,),
            ).fetchone()
            if previous and previous[0] == session_id:
                deltas = tuple(max(0, value - prior) if value >= prior else value for value, prior in zip(current, previous[1:]))
            else:
                deltas = current
            db.execute("""INSERT INTO traffic_devices(device_id,name,profile,address,mac,updated_at)
                VALUES(?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET
                name=excluded.name,profile=excluded.profile,address=excluded.address,mac=excluded.mac,updated_at=excluded.updated_at""",
                (device_id, device.get("name", ""), device.get("profile", ""), device.get("address", ""), device.get("mac", "") or "", now))
            db.execute("""INSERT INTO traffic_samples(device_id,bucket_start,upload_packets,upload_bytes,download_packets,download_bytes)
                VALUES(?,?,?,?,?,?) ON CONFLICT(device_id,bucket_start) DO UPDATE SET
                upload_packets=upload_packets+excluded.upload_packets,
                upload_bytes=upload_bytes+excluded.upload_bytes,
                download_packets=download_packets+excluded.download_packets,
                download_bytes=download_bytes+excluded.download_bytes""", (device_id, bucket, *deltas))
            db.execute("""INSERT INTO traffic_state(device_id,session_id,upload_packets,upload_bytes,download_packets,download_bytes)
                VALUES(?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET
                session_id=excluded.session_id,upload_packets=excluded.upload_packets,upload_bytes=excluded.upload_bytes,
                download_packets=excluded.download_packets,download_bytes=excluded.download_bytes""", (device_id, session_id, *current))
        db.execute("DELETE FROM traffic_samples WHERE bucket_start < ?", (now - RETENTION_SECONDS,))
    os.chmod(path, 0o644)
