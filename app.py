#!/usr/bin/env python3
"""WEARLY school pilot with server-side admin authentication."""

from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time


ROOT = Path(__file__).resolve().parent
# Production defaults to Coolify's persistent volume. Set WEARLY_DATA_DIR only for local checks.
DATA_DIR = Path(os.environ.get("WEARLY_DATA_DIR", "/data"))
DB = DATA_DIR / "wearly.db"
DB.parent.mkdir(parents=True, exist_ok=True)
PORT = int(os.environ.get("PORT", "8003"))
HOST = os.environ.get("WEARLY_HOST", "0.0.0.0")
COOKIE_NAME = "wearly_admin"
SESSION_TTL = 8 * 60 * 60
# Set only a PBKDF2 hash here with make_admin_secrets.py; never put the plain password in code.
PASSWORD_HASH = "pbkdf2_sha256$600000$lVXu73PozDS4KV-uEw-qMg$xRFx2epUWi4rMr0Y3yFGvt5oEtNVidahXtKzkHupVdk"
# A fresh in-memory signing key is created at every start; restarts require a new admin login.
SESSION_SECRET = secrets.token_bytes(32)
COOKIE_SECURE = os.environ.get("WEARLY_COOKIE_SECURE", "1").lower() not in {"0", "false", "no"}
STATE_LOCK = threading.RLock()
LOGIN_LOCK = threading.Lock()
LOGIN_FAILURES = {}
LOGIN_WINDOW = 15 * 60
LOGIN_MAX_FAILURES = 10

try:
    SCHOOL_TZ = ZoneInfo(os.environ.get("WEARLY_TIMEZONE", "Europe/Moscow"))
except Exception:
    SCHOOL_TZ = ZoneInfo("UTC")

SEED = {
    "hats": [
        {"id": "001", "name": "Красная новогодняя шапка", "description": "Красная, белая опушка; универсальный размер.", "photo": "", "status": "box"},
        {"id": "002", "name": "Зелёная новогодняя шапка", "description": "Зелёная с белой опушкой; универсальный размер.", "photo": "", "status": "box"},
        {"id": "003", "name": "Белая новогодняя шапка", "description": "Белая с помпоном; универсальный размер.", "photo": "", "status": "box"},
    ],
    "rentals": [],
    "reports": [],
    "events": [],
    "issueMode": "auto",
    "override": "auto",
}


def open_db():
    con = sqlite3.connect(DB, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=15000")
    return con


with open_db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
    if not con.execute("SELECT 1 FROM app_state WHERE id=1").fetchone():
        con.execute("INSERT INTO app_state(id,payload) VALUES(1,?)", (json.dumps(SEED, ensure_ascii=False),))


def load_state_unlocked():
    with open_db() as con:
        row = con.execute("SELECT payload FROM app_state WHERE id=1").fetchone()
    state = json.loads(row["payload"])
    state.setdefault("hats", [])
    state.setdefault("rentals", [])
    state.setdefault("reports", [])
    state.setdefault("events", [])
    state["issueMode"] = state.get("issueMode") or state.get("override") or "auto"
    return state


def save_state_unlocked(state):
    state["override"] = state.get("issueMode", "auto")
    payload = json.dumps(state, ensure_ascii=False)
    with open_db() as con:
        con.execute("UPDATE app_state SET payload=? WHERE id=1", (payload,))


def active_rentals(state):
    return [r for r in state["rentals"] if not r.get("returnedAt")]


def issue_mode(state):
    mode = state.get("issueMode") or state.get("override") or "auto"
    return mode if isinstance(mode, str) and mode in {"auto", "open", "closed"} else "closed"


def public_view(state):
    active = active_rentals(state)
    active_ids = {str(r.get("hatId", "")) for r in active}
    hats = []
    for hat in state["hats"]:
        hats.append({
            "id": hat.get("id", ""),
            "name": hat.get("name", ""),
            "description": hat.get("description", ""),
            "photo": hat.get("photo", ""),
            "available": str(hat.get("id", "")) not in active_ids,
        })
    return {
        "hats": hats,
        "activeHatIds": sorted(active_ids),
        "activeCount": len(active),
        "issueMode": issue_mode(state),
    }


def due_time(now=None):
    """Return (due datetime, is_break) using the pilot's school schedule."""
    now = now or datetime.now(SCHOOL_TZ)
    minute = now.hour * 60 + now.minute

    def minutes(value):
        hour, mins = map(int, value.split(":"))
        return hour * 60 + mins

    starts = ["08:30", "09:25", "10:25", "11:25", "12:30", "13:25", "14:20", "16:00"]
    ends = ["09:15", "10:10", "11:10", "12:10", "13:15", "14:10", "15:05", "16:45"]
    lesson = -1
    on_break = False
    for idx in range(8):
        if minutes(starts[idx]) <= minute < minutes(ends[idx]):
            lesson = idx
            break
        if idx < 7 and minutes(ends[idx]) <= minute < minutes(starts[idx + 1]):
            lesson = idx + 1
            on_break = True
            break
    if minute < minutes(starts[0]):
        lesson = 0
    if lesson < 0:
        return None, False

    due = ends[7] if lesson == 7 else starts[lesson + 1]
    hour, mins = map(int, due.split(":"))
    return now.replace(hour=hour, minute=mins, second=0, microsecond=0), on_break


def clean_text(value, max_length):
    if not isinstance(value, str):
        return ""
    value = " ".join(value.split())
    if len(value) > max_length:
        raise ValueError("Слишком длинное значение")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("Недопустимые символы")
    return value


def password_matches(candidate):
    try:
        algorithm, rounds, salt_text, expected_text = PASSWORD_HASH.split("$", 3)
        rounds = int(rounds)
        if algorithm != "pbkdf2_sha256" or not 100_000 <= rounds <= 2_000_000:
            return False
        def decode(value):
            value = value.encode("ascii")
            return base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))

        salt = decode(salt_text)
        expected = decode(expected_text)
        if len(salt) != 16 or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, rounds, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def make_session():
    expires = int(time.time()) + SESSION_TTL
    nonce = secrets.token_urlsafe(32)
    body = f"{expires}.{nonce}"
    signature = hmac.new(SESSION_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{signature}"


def valid_session(cookie_header):
    if len(SESSION_SECRET) < 32:
        return False
    try:
        cookies = SimpleCookie()
        cookies.load(cookie_header or "")
        raw = cookies[COOKIE_NAME].value
        expires_text, nonce, signature = raw.split(".", 2)
        expires = int(expires_text)
        if expires < int(time.time()) or expires > int(time.time()) + SESSION_TTL + 60:
            return False
        body = f"{expires}.{nonce}"
        expected = hmac.new(SESSION_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(signature, expected)
    except Exception:
        return False


def login_retry_after(client_key):
    now = time.monotonic()
    with LOGIN_LOCK:
        attempts = [stamp for stamp in LOGIN_FAILURES.get(client_key, []) if now - stamp < LOGIN_WINDOW]
        if attempts:
            LOGIN_FAILURES[client_key] = attempts
        else:
            LOGIN_FAILURES.pop(client_key, None)
        if len(attempts) >= LOGIN_MAX_FAILURES:
            return max(1, int(LOGIN_WINDOW - (now - attempts[0])))
    return 0


def record_login_failure(client_key):
    now = time.monotonic()
    with LOGIN_LOCK:
        attempts = [stamp for stamp in LOGIN_FAILURES.get(client_key, []) if now - stamp < LOGIN_WINDOW]
        attempts.append(now)
        LOGIN_FAILURES[client_key] = attempts


def clear_login_failures(client_key):
    with LOGIN_LOCK:
        LOGIN_FAILURES.pop(client_key, None)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.address_string(), fmt % args))

    def send_json(self, status, value, extra_headers=None):
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        for name, val in (extra_headers or {}).items():
            self.send_header(name, val)
        self.end_headers()
        self.wfile.write(data)

    def read_json(self, max_length=32_000):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Некорректный запрос")
        if length < 1 or length > max_length:
            raise ValueError("Некорректный размер запроса")
        try:
            value = json.loads(self.rfile.read(length))
        except Exception:
            raise ValueError("Некорректный JSON")
        if not isinstance(value, dict):
            raise ValueError("Некорректный запрос")
        return value

    def same_origin(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if not origin or not host:
            return False
        parsed = urlsplit(origin)
        return parsed.scheme in {"http", "https"} and parsed.netloc.casefold() == host.casefold()

    def require_admin(self):
        if not valid_session(self.headers.get("Cookie", "")):
            self.send_json(401, {"error": "Нужен вход администратора"})
            return False
        return True

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/public/state":
            with STATE_LOCK:
                result = public_view(load_state_unlocked())
            self.send_json(200, result)
            return
        if path == "/api/admin/state":
            if not self.require_admin():
                return
            with STATE_LOCK:
                result = load_state_unlocked()
            self.send_json(200, result)
            return
        if path == "/background.png":
            image = (ROOT / "background.png").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Length", str(len(image)))
            self.end_headers()
            self.wfile.write(image)
            return
        if path in {"/", "/index.html"}:
            self.path = "/index.html"
            super().do_GET()
            return
        self.send_error(404)

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self.same_origin():
            self.send_json(403, {"error": "Недопустимый источник запроса"})
            return

        try:
            if path == "/api/admin/login":
                self.login()
                return
            if path == "/api/admin/logout":
                if not self.require_admin():
                    return
                self.send_json(200, {"ok": True}, {"Set-Cookie": f"{COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")})
                return
            if path == "/api/public/rent":
                self.rent(self.read_json())
                return
            if path == "/api/public/return":
                self.return_item(self.read_json())
                return
            if path.startswith("/api/admin/"):
                if not self.require_admin():
                    return
                body = self.read_json()
                if path == "/api/admin/mode":
                    self.change_mode(body)
                elif path == "/api/admin/items":
                    self.change_item(body)
                elif path == "/api/admin/close-rental":
                    self.close_rental(body)
                else:
                    self.send_error(404)
                return
            self.send_error(404)
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(500, {"error": "Не удалось выполнить запрос"})

    def login(self):
        if not PASSWORD_HASH or len(SESSION_SECRET) < 32:
            self.send_json(503, {"error": "Вход администратора ещё не настроен в переменных сервера"})
            return
        # Coolify's reverse proxy appends the visitor address to this header.
        forwarded_for = self.headers.get("X-Forwarded-For", "")
        client_key = forwarded_for.rsplit(",", 1)[-1].strip() or self.client_address[0]
        retry_after = login_retry_after(client_key)
        if retry_after:
            self.send_json(429, {"error": "Слишком много попыток. Попробуй позже."}, {"Retry-After": str(retry_after)})
            return
        body = self.read_json(4_000)
        password = body.get("password")
        if not isinstance(password, str) or not password or len(password) > 1024 or not password_matches(password):
            record_login_failure(client_key)
            self.send_json(401, {"error": "Неверный пароль"})
            return
        clear_login_failures(client_key)
        cookie = f"{COOKIE_NAME}={make_session()}; Max-Age={SESSION_TTL}; Path=/; HttpOnly; SameSite=Strict"
        if COOKIE_SECURE:
            cookie += "; Secure"
        self.send_json(200, {"ok": True}, {"Set-Cookie": cookie})

    def rent(self, body):
        code = clean_text(body.get("code"), 16)
        first = clean_text(body.get("first"), 80)
        last = clean_text(body.get("last"), 80)
        group = clean_text(body.get("group"), 32)
        if not code.isascii() or not code.isdigit() or not first or not last or not group:
            raise ValueError("Проверь имя, фамилию, класс и код аксессуара")

        with STATE_LOCK:
            state = load_state_unlocked()
            mode = issue_mode(state)
            due, on_break = due_time()
            if mode == "closed":
                self.send_json(403, {"error": "Выдача закрыта администратором"})
                return
            if mode == "auto" and (due is None or not on_break):
                self.send_json(403, {"error": "В автоматическом режиме взять можно только на перемене"})
                return
            if not any(str(h.get("id")) == code for h in state["hats"]):
                self.send_json(404, {"error": "Код аксессуара не найден"})
                return
            current = active_rentals(state)
            if any(str(r.get("hatId")) == code for r in current):
                self.send_json(409, {"error": "Этот аксессуар уже взяли"})
                return
            person = f"{last} {first}"
            normalized_person = (person.casefold(), group.casefold())
            if any((str(r.get("studentName", "")).casefold(), str(r.get("group", "")).casefold()) == normalized_person for r in current):
                self.send_json(409, {"error": "У тебя уже есть активная аренда"})
                return
            if due is None:
                due = datetime.now(SCHOOL_TZ).replace(microsecond=0)
                due += timedelta(minutes=45)
            rental = {
                "id": "R" + str(int(time.time() * 1000)),
                "hatId": code,
                "studentName": person,
                "group": group,
                "dueAt": due.isoformat(),
                "returnedAt": None,
            }
            state["rentals"].append(rental)
            state["events"].insert(0, {"kind": "Взял", "hatId": code, "person": person, "details": "", "group": group, "at": datetime.now(SCHOOL_TZ).isoformat()})
            save_state_unlocked(state)
            result = public_view(state)
        self.send_json(200, {"ok": True, "state": result})

    def return_item(self, body):
        code = clean_text(body.get("code"), 16)
        first = clean_text(body.get("first"), 80)
        last = clean_text(body.get("last"), 80)
        group = clean_text(body.get("group"), 32)
        if not code.isascii() or not code.isdigit() or not first or not last or not group:
            raise ValueError("Проверь имя, фамилию, класс и код аксессуара")
        with STATE_LOCK:
            state = load_state_unlocked()
            rental = next((r for r in active_rentals(state) if str(r.get("hatId")) == code), None)
            if not rental:
                self.send_json(404, {"error": "Активная аренда не найдена"})
                return
            person = f"{last} {first}"
            rental["returnedAt"] = datetime.now(SCHOOL_TZ).isoformat()
            rental["returnedBy"] = person
            rental["returnGroup"] = group
            state["events"].insert(0, {"kind": "Вернул", "hatId": code, "person": person, "details": "", "group": group, "at": rental["returnedAt"]})
            save_state_unlocked(state)
            result = public_view(state)
        self.send_json(200, {"ok": True, "state": result})

    def change_mode(self, body):
        mode = body.get("mode")
        if not isinstance(mode, str) or mode not in {"auto", "open", "closed"}:
            raise ValueError("Неизвестный режим выдачи")
        with STATE_LOCK:
            state = load_state_unlocked()
            state["issueMode"] = mode
            labels = {"auto": "Автоматически — только на перемене", "open": "Разрешена вручную", "closed": "Запрещена"}
            state["events"].insert(0, {"kind": "Режим выдачи изменён", "hatId": "", "person": "Администратор", "details": labels[mode], "group": "", "at": datetime.now(SCHOOL_TZ).isoformat()})
            save_state_unlocked(state)
            result = state
        self.send_json(200, {"ok": True, "state": result})

    def change_item(self, body):
        action = body.get("action")
        code = clean_text(body.get("code"), 16)
        if not code.isascii() or not code.isdigit():
            raise ValueError("Код должен содержать только цифры")
        with STATE_LOCK:
            state = load_state_unlocked()
            if action == "add":
                name = clean_text(body.get("name"), 120)
                if not name:
                    raise ValueError("Укажи название аксессуара")
                if any(str(h.get("id")) == code for h in state["hats"]):
                    self.send_json(409, {"error": "Такой код уже есть"})
                    return
                state["hats"].append({"id": code, "name": name, "description": "", "photo": "", "status": "box"})
                state["events"].insert(0, {"kind": "Добавлен", "hatId": code, "person": "Администратор", "details": name, "group": "", "at": datetime.now(SCHOOL_TZ).isoformat()})
            elif action == "delete":
                rental = next((r for r in active_rentals(state) if str(r.get("hatId")) == code), None)
                if rental:
                    rental["returnedAt"] = datetime.now(SCHOOL_TZ).isoformat()
                    rental["nonReturn"] = True
                state["hats"] = [h for h in state["hats"] if str(h.get("id")) != code]
                state["events"].insert(0, {"kind": "Удалён", "hatId": code, "person": "Администратор", "details": "", "group": "", "at": datetime.now(SCHOOL_TZ).isoformat()})
            else:
                raise ValueError("Неизвестное действие")
            save_state_unlocked(state)
            result = state
        self.send_json(200, {"ok": True, "state": result})

    def close_rental(self, body):
        rental_id = clean_text(body.get("rentalId"), 80)
        with STATE_LOCK:
            state = load_state_unlocked()
            rental = next((r for r in active_rentals(state) if str(r.get("id")) == rental_id), None)
            if not rental:
                self.send_json(404, {"error": "Активная аренда не найдена"})
                return
            rental["returnedAt"] = datetime.now(SCHOOL_TZ).isoformat()
            rental["closedByAdmin"] = True
            person = f"{rental.get('studentName', '')}, {rental.get('group', '')}"
            state["events"].insert(0, {"kind": "Отмечена на складе", "hatId": rental.get("hatId", ""), "person": "Администратор", "details": person, "group": "", "at": rental["returnedAt"]})
            save_state_unlocked(state)
            result = state
        self.send_json(200, {"ok": True, "state": result})


def main():
    if not PASSWORD_HASH:
        print("WEARLY admin login is disabled until a password hash is set in app.py.")
    print(f"WEARLY listening on {HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
