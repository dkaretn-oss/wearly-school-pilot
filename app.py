#!/usr/bin/env python3
"""WEARLY school pilot: small LAN web app backed by SQLite."""
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
import json, sqlite3

ROOT = Path(__file__).resolve().parent
DB = ROOT / "wearly.db"
SEED = {
    "hats": [
        {"id":"001","name":"Красная новогодняя шапка","description":"Красная, белая опушка; универсальный размер.","photo":"","status":"box"},
        {"id":"002","name":"Зелёная новогодняя шапка","description":"Зелёная с белой опушкой; универсальный размер.","photo":"","status":"box"},
        {"id":"003","name":"Белая новогодняя шапка","description":"Белая с помпоном; универсальный размер.","photo":"","status":"box"}],
    "rentals": [], "reports": [], "events": [], "override": "auto"
}
with sqlite3.connect(DB) as con:
    con.execute("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
    if not con.execute("SELECT 1 FROM app_state WHERE id=1").fetchone():
        con.execute("INSERT INTO app_state(id,payload) VALUES(1,?)", (json.dumps(SEED, ensure_ascii=False),))

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)
    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.address_string(), fmt % args))
    def do_GET(self):
        if self.path == "/background.png":
            image = (ROOT / "background.png").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(image)))
            self.end_headers()
            self.wfile.write(image)
            return
        if self.path == "/api/state":
            with sqlite3.connect(DB) as con:
                payload = con.execute("SELECT payload FROM app_state WHERE id=1").fetchone()[0]
            data = payload.encode()
            self.send_response(200); self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            return
        if self.path == "/":
            self.path = "/index.html"
        if self.path == "/index.html":
            super().do_GET()
            return
        self.send_error(404)
    def do_POST(self):
        if self.path != "/api/state":
            self.send_error(404); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 5_000_000: self.send_error(413); return
            state = json.loads(self.rfile.read(length))
            if not isinstance(state, dict) or not all(k in state for k in ("hats","rentals","reports","events")):
                self.send_error(400, "Invalid state"); return
            if any(not str(h.get("id", "")).isdigit() for h in state["hats"]):
                self.send_error(400, "Accessory codes must contain digits only"); return
            if any(not str(r.get("hatId", "")).isdigit() for r in state["rentals"]):
                self.send_error(400, "Accessory codes must contain digits only"); return
            # Не даём записать больше одной активной аренды на ученика или вещь.
            people, items = set(), set()
            for rental in state["rentals"]:
                if rental.get("returnedAt"):
                    continue
                person = (rental.get("studentName", "").strip().casefold(),
                          rental.get("group", "").strip().casefold())
                item = rental.get("hatId", "").strip().casefold()
                if person in people or item in items:
                    self.send_error(409, "One active rental per student and item"); return
                people.add(person)
                items.add(item)
            payload = json.dumps(state, ensure_ascii=False)
            with sqlite3.connect(DB) as con:
                con.execute("UPDATE app_state SET payload=? WHERE id=1", (payload,))
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"OK")
        except Exception as exc:
            self.send_error(400, str(exc))

print("WEARLY showcase. Открой на этом Mac: http://127.0.0.1:8003")
print("Телефон в том же Wi-Fi: http://<IP-адрес-Mac>:8003")
print("База данных: wearly.db. Для остановки нажми Ctrl+C.")
ThreadingHTTPServer(("0.0.0.0", 8003), Handler).serve_forever()
