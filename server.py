"""KIRA local rules dashboard. Python standard library only; loopback only."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote
import json
import re
import sqlite3

ROOT = Path(__file__).resolve().parent
DB = ROOT / "kira.sqlite3"
HOST = "127.0.0.1"
PORT = 8765
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, domain TEXT NOT NULL UNIQUE, action TEXT NOT NULL CHECK(action IN ('block','allow')), note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    return db

class Handler(BaseHTTPRequestHandler):
    server_version = "KIRA-Local/0.1"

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
        if path == "/api/rules":
            with connect() as db:
                rows = [dict(r) for r in db.execute("SELECT * FROM rules ORDER BY domain")]
            return self.send_json({"rules": rows, "enforcement": "not_configured"})
        if path == "/api/health":
            return self.send_json({"status": "ok", "enforcement": "not_configured"})
        if path == "/" or path == "/index.html":
            file = ROOT / "dist" / "index.html"
            if not file.exists():
                return self.send_json({"error":"Frontend is not built. Run npm run build."}, 503)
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
                return self.send_json({"error":"Not found"},404)
            mime = "text/javascript; charset=utf-8" if file.suffix == ".js" else "text/css; charset=utf-8" if file.suffix == ".css" else "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if path == "/backup":
            with connect() as db:
                rows = [dict(r) for r in db.execute("SELECT domain,action,note FROM rules ORDER BY domain")]
            data = json.dumps({"format":"kira-rules-v1", "rules":rows}, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", "attachment; filename=kira-rules-backup.json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        return self.send_json({"error":"Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/rules":
            try:
                item = self.body()
                domain = str(item.get("domain", "")).strip().lower().rstrip(".")
                action = item.get("action")
                note = str(item.get("note", "")).strip()[:240]
                if not DOMAIN_RE.fullmatch(domain):
                    raise ValueError("Enter a valid domain, such as example.com")
                if action not in ("block", "allow"):
                    raise ValueError("Action must be block or allow")
                with connect() as db:
                    cur = db.execute("INSERT INTO rules(domain,action,note) VALUES(?,?,?)", (domain,action,note))
                    rule_id = cur.lastrowid
                return self.send_json({"id":rule_id,"domain":domain,"action":action,"note":note}, 201)
            except sqlite3.IntegrityError:
                return self.send_json({"error":"That domain already has a rule"}, 409)
            except ValueError as e:
                return self.send_json({"error":str(e)}, 400)
        if path == "/api/restore":
            try:
                data = self.body()
                if data.get("format") != "kira-rules-v1" or not isinstance(data.get("rules"), list) or len(data["rules"]) > 5000:
                    raise ValueError("Unsupported backup format or too many rules")
                clean=[]
                for item in data["rules"]:
                    domain=str(item.get("domain","")).strip().lower().rstrip(".")
                    action=item.get("action")
                    if not DOMAIN_RE.fullmatch(domain) or action not in ("block","allow"):
                        raise ValueError("Backup contains an invalid domain or action")
                    clean.append((domain,action,str(item.get("note", ""))[:240]))
                with connect() as db:
                    db.execute("DELETE FROM rules")
                    db.executemany("INSERT INTO rules(domain,action,note) VALUES(?,?,?)", clean)
                return self.send_json({"restored":len(clean)})
            except (ValueError, TypeError, sqlite3.IntegrityError) as e:
                return self.send_json({"error":str(e)},400)
        return self.send_json({"error":"Not found"},404)

    def do_DELETE(self):
        match = re.fullmatch(r"/api/rules/(\d+)", urlparse(self.path).path)
        if not match:
            return self.send_json({"error":"Not found"},404)
        with connect() as db:
            cur=db.execute("DELETE FROM rules WHERE id=?",(int(match.group(1)),))
        return self.send_json({"deleted":cur.rowcount == 1}, 200 if cur.rowcount else 404)

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

if __name__ == "__main__":
    connect().close()
    print(f"KIRA local dashboard: http://{HOST}:{PORT}")
    print("Local rule management only; no firewall or DNS enforcement is configured.")
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
