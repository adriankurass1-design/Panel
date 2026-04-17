import hashlib
import html
import hmac
import mimetypes
import os
import secrets
import socket
import sqlite3
from datetime import datetime, timedelta
from email import policy
from email.parser import BytesParser
from http import cookies
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote
from wsgiref.simple_server import make_server


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "panel.sqlite3"
STATIC_DIR = BASE_DIR / "static"
ASSETS_DIR = STATIC_DIR / "assets"
UPLOADS_DIR = STATIC_DIR / "uploads"
TRADER_UPLOADS_DIR = UPLOADS_DIR / "handlarze"
WITNESS_UPLOADS_DIR = UPLOADS_DIR / "swiadkowie"
VEHICLE_RAID_UPLOADS_DIR = UPLOADS_DIR / "auta-napady"
HOST = (os.environ.get("PANEL_BIND_HOST", "0.0.0.0") or "0.0.0.0").strip()
PUBLIC_HOST = "109.243.5.53"
try:
    PORT = int((os.environ.get("PANEL_PORT", "8080") or "8080").strip())
except ValueError:
    PORT = 8080
URL_SCHEME = "http"
ACTIVE_URL_SCHEME = ((os.environ.get("PANEL_URL_SCHEME", URL_SCHEME) or URL_SCHEME).strip().lower() or URL_SCHEME)
PUBLIC_FORM_PATH = "/strona-dtu"
OWNER_LOGIN = "owner"
OWNER_PASSWORD = "Owner123!"
DEFAULT_AVATAR = "/static/assets/default-avatar.svg"
DEFAULT_LOGO = "/static/assets/default-logo.svg"
DEFAULT_RANKS = ["Ranga 1", "Ranga 2", "Ranga 3", "Ranga 4", "Ranga 5", "Ranga 6", "Ranga 7", "Ranga 8"]
SESSIONS = {}
SESSION_LIFETIME = timedelta(hours=8)
PASSWORD_ITERATIONS = 200_000
AUTHOR_SIGNATURE = "panel-author: adria"
DB_READY = False
WITNESS_MAX_IMAGES = 10
TRADER_EVIDENCE_MAX_IMAGES = 10
VEHICLE_RAID_MAX_IMAGES = 10


def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def detect_local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def host_includes_port(host_value):
    host_value = (host_value or "").strip()
    if not host_value:
        return False
    if host_value.startswith("["):
        return "]:" in host_value
    return host_value.count(":") == 1


def host_with_port(host_value, scheme):
    cleaned = (host_value or "").strip()
    if not cleaned:
        return ""
    if host_includes_port(cleaned):
        return cleaned
    if (scheme == "http" and PORT == 80) or (scheme == "https" and PORT == 443):
        return cleaned
    return f"{cleaned}:{PORT}"


def request_public_scheme(environ=None):
    if environ:
        forwarded = (environ.get("HTTP_X_FORWARDED_PROTO", "") or "").split(",", 1)[0].strip().lower()
        if forwarded:
            return forwarded
        request_scheme = (environ.get("wsgi.url_scheme", "") or "").strip().lower()
        if request_scheme:
            return request_scheme
    return ACTIVE_URL_SCHEME


def request_public_host(environ=None):
    if environ:
        forwarded = (environ.get("HTTP_X_FORWARDED_HOST", "") or "").split(",", 1)[0].strip()
        if forwarded:
            return forwarded
        http_host = (environ.get("HTTP_HOST", "") or "").strip()
        if http_host:
            return http_host
        server_name = (environ.get("SERVER_NAME", "") or "").strip()
        server_port = (environ.get("SERVER_PORT", "") or "").strip()
        if server_name:
            if server_port and server_port not in {"80", "443"}:
                return host_with_port(server_name, request_public_scheme(environ))
            return server_name
    if PUBLIC_HOST:
        return host_with_port(PUBLIC_HOST, ACTIVE_URL_SCHEME)
    if HOST not in {"0.0.0.0", "127.0.0.1", "localhost"}:
        return host_with_port(HOST, ACTIVE_URL_SCHEME)
    return host_with_port(detect_local_ip(), ACTIVE_URL_SCHEME)


def public_url(path, environ=None):
    normalized_path = path if path.startswith("/") else f"/{path}"
    scheme = request_public_scheme(environ)
    host_value = request_public_host(environ)
    return f"{scheme}://{host_value}{normalized_path}"


def password_hash(value):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt.encode("utf-8"), PASSWORD_ITERATIONS).hex()
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt}${digest}"


def verify_password(value, stored_hash):
    if stored_hash.startswith("pbkdf2_sha256$"):
        try:
            _, iterations_text, salt, expected = stored_hash.split("$", 3)
            actual = hashlib.pbkdf2_hmac(
                "sha256",
                value.encode("utf-8"),
                salt.encode("utf-8"),
                int(iterations_text),
            ).hex()
            return hmac.compare_digest(actual, expected), actual != expected
        except (ValueError, TypeError):
            return False, False
    legacy_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash, stored_hash), True


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def add_log(conn, actor, action_name, details):
    conn.execute(
        "INSERT INTO logs(created_at, actor_login, action_name, details) VALUES (?, ?, ?, ?)",
        (now_text(), actor, action_name, details),
    )


def setting(conn, key, fallback=""):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else fallback


def set_setting(conn, key, value):
    conn.execute(
        "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def public_asset_url(value, fallback):
    chosen = (value or "").strip() or fallback
    return html.escape(chosen)


def display_role_type(role_type):
    mapping = {
        "member": "DTU",
        "prokurator": "prokurator",
        "owner": "owner",
    }
    return mapping.get((role_type or "").strip(), role_type or "")


def normalize_role_type(value, fallback="member"):
    role_type = (value or "").strip().lower()
    if role_type == "dtu":
        return "member"
    if role_type in {"member", "prokurator", "owner"}:
        return role_type
    return fallback


def normalize_external_url(value):
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith("/"):
        return cleaned
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://", "mailto:", "tel:")):
        return cleaned
    if cleaned.startswith("//"):
        return f"https:{cleaned}"
    return f"https://{cleaned}"


def is_windows_absolute_path(value):
    cleaned = (value or "").strip()
    return len(cleaned) > 2 and cleaned[1] == ":" and cleaned[2] in {"\\", "/"}


def trader_file_url(value):
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    if is_windows_absolute_path(cleaned):
        return f"/handlarze/file?path={quote(cleaned)}"
    return normalize_external_url(cleaned)


def trader_attachment_kind(value):
    target = trader_file_url(value)
    content_type = mimetypes.guess_type(target)[0] or ""
    if content_type.startswith("image/"):
        return "image", target
    if content_type.startswith("video/"):
        return "video", target
    if content_type == "application/pdf":
        return "pdf", target
    return "file", target


def trader_attachment_name(value):
    cleaned = (value or "").strip().replace("\\", "/")
    if not cleaned:
        return "zalacznik"
    return cleaned.rsplit("/", 1)[-1] or "zalacznik"


def trader_attachment_html(value):
    if not (value or "").strip():
        return ""
    kind, target = trader_attachment_kind(value)
    safe_target = html.escape(target)
    safe_name = html.escape(trader_attachment_name(value))
    if kind == "image":
        return (
            f"<div class='chat-attachment'>"
            f"<img class='chat-image' src='{safe_target}' alt='{safe_name}'>"
            f"<div style='margin-top:10px'><a class='btn' href='{safe_target}' target='_blank' rel='noopener noreferrer'>Otworz obraz</a></div>"
            f"</div>"
        )
    if kind == "video":
        return (
            f"<div class='chat-attachment'>"
            f"<video class='chat-video' controls preload='metadata' src='{safe_target}'></video>"
            f"<div style='margin-top:10px'><a class='btn' href='{safe_target}' target='_blank' rel='noopener noreferrer'>Otworz wideo</a></div>"
            f"</div>"
        )
    if kind == "pdf":
        return (
            f"<div class='chat-attachment'>"
            f"<div class='chat-file'>{safe_name}</div>"
            f"<div style='margin-top:10px'><a class='btn' href='{safe_target}' target='_blank' rel='noopener noreferrer'>Otworz PDF</a></div>"
            f"</div>"
        )
    return (
        f"<div class='chat-attachment'>"
        f"<div class='chat-file'>{safe_name}</div>"
        f"<div style='margin-top:10px'><a class='btn' href='{safe_target}' target='_blank' rel='noopener noreferrer'>Otworz zalacznik</a></div>"
        f"</div>"
    )


def trader_case_evidence_entries(case_row):
    if not case_row:
        return []
    return [
        line.strip()
        for line in (case_row["evidence_links"] or "").splitlines()
        if line.strip()
    ]


def parse_multipart_form(environ):
    values = {}
    files = {}
    try:
        content_length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        content_length = 0
    raw_body = environ["wsgi.input"].read(content_length)
    content_type = environ.get("CONTENT_TYPE", "")
    if not raw_body or "multipart/form-data" not in content_type.lower():
        return values, files

    def normalized_field_name(name):
        cleaned = (name or "").strip()
        if cleaned.endswith("[]"):
            return cleaned[:-2]
        return cleaned

    def store_file(field_name, filename, payload):
        if not field_name or not filename:
            return
        normalized_name = normalized_field_name(field_name)
        file_info = {
            "filename": filename,
            "content": payload,
        }
        if normalized_name in files:
            existing = files[normalized_name]
            if isinstance(existing, list):
                existing.append(file_info)
            else:
                files[normalized_name] = [existing, file_info]
        else:
            files[normalized_name] = file_info

    def walk_parts(part, inherited_name=""):
        if part.is_multipart():
            child_name = normalized_field_name(part.get_param("name", header="content-disposition") or inherited_name)
            for child in part.iter_parts():
                walk_parts(child, child_name)
            return
        disposition = part.get_content_disposition()
        field_name = normalized_field_name(part.get_param("name", header="content-disposition") or inherited_name)
        filename = part.get_filename()
        if disposition != "form-data" and not (filename and field_name):
            return
        raw_payload = part.get_payload(decode=True)
        if isinstance(raw_payload, bytes):
            payload = raw_payload
        elif isinstance(raw_payload, str):
            payload = raw_payload.encode("utf-8")
        else:
            payload = b""
        if not field_name:
            return
        if filename:
            store_file(field_name, filename, payload)
            return
        charset = part.get_content_charset() or "utf-8"
        values[field_name] = payload.decode(charset, errors="replace")

    header_blob = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    message = BytesParser(policy=policy.default).parsebytes(header_blob + raw_body)
    walk_parts(message)
    return values, files


def uploaded_file_entries(files, field_name):
    if not files:
        return []
    value = files.get(field_name)
    if value is None and field_name.endswith("[]"):
        value = files.get(field_name[:-2])
    if value is None and not field_name.endswith("[]"):
        value = files.get(f"{field_name}[]")
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def limited_uploaded_file_entries(files, field_name, limit):
    return uploaded_file_entries(files, field_name)[: max(0, limit)]


def save_uploaded_file(file_item, target_dir, public_prefix):
    if not file_item or not file_item.get("filename"):
        return ""
    original_name = Path(file_item["filename"]).name
    safe_name = "".join(ch for ch in original_name if ch.isalnum() or ch in {".", "-", "_"}).strip("._")
    if not safe_name:
        safe_name = "zalacznik.bin"
    target_name = f"{secrets.token_hex(8)}_{safe_name}"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / target_name
    content = file_item.get("content", b"")
    if not content:
        return ""
    target.write_bytes(content)
    return f"{public_prefix}/{target_name}"


def save_trader_upload(file_item):
    return save_uploaded_file(file_item, TRADER_UPLOADS_DIR, "/static/uploads/handlarze")


def delete_public_upload(public_url):
    cleaned = (public_url or "").strip()
    if not cleaned.startswith("/static/uploads/"):
        return
    target = (BASE_DIR / cleaned.lstrip("/").replace("/", "\\")).resolve()
    uploads_root = UPLOADS_DIR.resolve()
    if not str(target).startswith(str(uploads_root)) or not target.is_file():
        return
    target.unlink()


def prosecutor_access_rank_ids(conn):
    raw_value = setting(conn, "member_staff_rank_ids", "")
    rank_ids = []
    for chunk in raw_value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            rank_ids.append(int(chunk))
        except ValueError:
            continue
    return set(rank_ids)


def user_can_view_prosecutors(conn, user):
    if not user:
        return False
    if user["role_type"] in {"owner", "prokurator"}:
        return True
    return int(user["rank_id"]) in prosecutor_access_rank_ids(conn)


def request_access_rank_ids(conn):
    raw_value = setting(conn, "member_request_rank_ids", "")
    rank_ids = []
    for chunk in raw_value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            rank_ids.append(int(chunk))
        except ValueError:
            continue
    return set(rank_ids)


def user_can_view_requests(conn, user):
    if not user:
        return False
    if user["role_type"] == "owner":
        return True
    return int(user["rank_id"]) in request_access_rank_ids(conn)


def trader_access_rank_ids(conn):
    raw_value = setting(conn, "member_trader_rank_ids", "")
    rank_ids = []
    for chunk in raw_value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            rank_ids.append(int(chunk))
        except ValueError:
            continue
    return set(rank_ids)


def user_can_view_all_trader_cases(conn, user):
    if not user:
        return False
    if user["role_type"] in {"owner", "prokurator"}:
        return True
    return int(user["rank_id"]) in trader_access_rank_ids(conn)


def trader_archive_access_rank_ids(conn):
    raw_value = setting(conn, "member_trader_archive_rank_ids", "")
    rank_ids = []
    for chunk in raw_value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            rank_ids.append(int(chunk))
        except ValueError:
            continue
    return set(rank_ids)


def user_can_view_all_trader_archive(conn, user):
    if not user:
        return False
    if user["role_type"] in {"owner", "prokurator"}:
        return True
    return int(user["rank_id"]) in trader_archive_access_rank_ids(conn)


def rank_outfit_data(conn, rank_id):
    return {
        "name": setting(conn, f"rank_outfit_name_{rank_id}", ""),
        "image_url": setting(conn, f"rank_outfit_image_{rank_id}", ""),
        "details": setting(conn, f"rank_outfit_details_{rank_id}", ""),
    }


def trader_status_map():
    return {
        "green": ("Oczekiwanie na nakaz od prokuratury", "#2ecc71", "🟢"),
        "yellow": ("Wydany nakaz, mozliwosc zlapania handlarza", "#f1c40f", "🟡"),
        "blue": ("Teczka zakonczona sukcesem", "#3498db", "🔵"),
        "red": ("Teczka wstrzymana", "#e74c3c", "🔴"),
        "black": ("Teczka przedawniona / minelo +14 dni", "#6b7280", "⚫"),
    }


def trader_status_label(status_key):
    return trader_status_map().get(status_key, trader_status_map()["green"])


def trader_archived_statuses():
    return {"blue", "red", "black"}


def is_trader_case_archived(status_key):
    return status_key in trader_archived_statuses()


def user_can_view_crown_witnesses(user):
    return bool(user and user["role_type"] in {"member", "owner"})


def user_can_create_crown_witnesses(user):
    return bool(user and user["role_type"] == "member")


def user_can_view_vehicle_raids(user):
    return bool(user and user["role_type"] in {"member", "owner"})


def user_can_create_vehicle_raids(user):
    return bool(user and user["role_type"] == "member")


def crown_witness_status_map():
    return {
        "green": ("Macie kontakt", "#2ecc71", "🟢"),
        "red": ("Nie macie kontaktu", "#e74c3c", "🔴"),
    }


def crown_witness_status_label(status_key):
    return crown_witness_status_map().get(status_key, crown_witness_status_map()["green"])


def init_db():
    global DB_READY
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    TRADER_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    WITNESS_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    VEHICLE_RAID_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    conn = db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ranks (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT NOT NULL UNIQUE,
            uid_code TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            avatar_url TEXT NOT NULL,
            discord_tag TEXT NOT NULL DEFAULT '',
            discord_connected INTEGER NOT NULL DEFAULT 0,
            rank_id INTEGER NOT NULL,
            role_type TEXT NOT NULL DEFAULT 'member',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_login TEXT
        );
        CREATE TABLE IF NOT EXISTS trainings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            drive_url TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS training_passes (
            user_id INTEGER NOT NULL,
            training_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, training_id)
        );
        CREATE TABLE IF NOT EXISTS training_instructors (
            user_id INTEGER NOT NULL,
            training_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, training_id)
        );
        CREATE TABLE IF NOT EXISTS public_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_type TEXT NOT NULL,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            uid_code TEXT NOT NULL,
            discord_tag TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS trader_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_user_id INTEGER NOT NULL,
            assigned_prosecutor_id INTEGER,
            status_color TEXT NOT NULL DEFAULT 'green',
            detective_name TEXT NOT NULL DEFAULT '',
            suspect_name TEXT NOT NULL DEFAULT '',
            organization TEXT NOT NULL DEFAULT '',
            suspect_uid TEXT NOT NULL DEFAULT '',
            suspect_phone TEXT NOT NULL DEFAULT '',
            house_info TEXT NOT NULL DEFAULT '',
            apartment_info TEXT NOT NULL DEFAULT '',
            sale_items TEXT NOT NULL DEFAULT '',
            amount_text TEXT NOT NULL DEFAULT '',
            legal_articles TEXT NOT NULL DEFAULT '',
            evidence_links TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS trader_case_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            author_user_id INTEGER NOT NULL,
            message_text TEXT NOT NULL DEFAULT '',
            attachment_url TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS crown_witness_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_user_id INTEGER NOT NULL,
            status_color TEXT NOT NULL DEFAULT 'green',
            detective_name TEXT NOT NULL DEFAULT '',
            detective_uid TEXT NOT NULL DEFAULT '',
            witness_name TEXT NOT NULL DEFAULT '',
            witness_uid TEXT NOT NULL DEFAULT '',
            organization TEXT NOT NULL DEFAULT '',
            phone_number TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS crown_witness_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL,
            image_url TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vehicle_raid_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_user_id INTEGER NOT NULL,
            detective_name TEXT NOT NULL DEFAULT '',
            vehicle_brand TEXT NOT NULL DEFAULT '',
            owner_name TEXT NOT NULL DEFAULT '',
            situation_description TEXT NOT NULL DEFAULT '',
            evidence_info TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vehicle_raid_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL,
            image_url TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            actor_login TEXT NOT NULL,
            action_name TEXT NOT NULL,
            details TEXT NOT NULL
        );
        """
    )
    if cur.execute("SELECT COUNT(*) FROM ranks").fetchone()[0] == 0:
        cur.executemany("INSERT INTO ranks(name) VALUES (?)", [(name,) for name in DEFAULT_RANKS])
    for key, value in {
        "site_title": "WYDZIAL",
        "panel_name": "WYDZIAL",
        "logo_url": DEFAULT_LOGO,
        "accent": "#2f6df6",
    }.items():
        cur.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (key, value))
    if cur.execute("SELECT COUNT(*) FROM trainings").fetchone()[0] == 0:
        for name in ["Szkolenie podstawowe", "Szkolenie patrolowe", "Szkolenie dowodzenia"]:
            cur.execute("INSERT INTO trainings(name, created_at) VALUES (?, ?)", (name, now_text()))
    columns = [row[1] for row in cur.execute("PRAGMA table_info(trainings)").fetchall()]
    if "drive_url" not in columns:
        cur.execute("ALTER TABLE trainings ADD COLUMN drive_url TEXT NOT NULL DEFAULT ''")
    user_columns = [row[1] for row in cur.execute("PRAGMA table_info(users)").fetchall()]
    if "uid_code" not in user_columns:
        cur.execute("ALTER TABLE users ADD COLUMN uid_code TEXT NOT NULL DEFAULT ''")
    public_request_columns = [row[1] for row in cur.execute("PRAGMA table_info(public_requests)").fetchall()]
    if "discord_tag" not in public_request_columns:
        cur.execute("ALTER TABLE public_requests ADD COLUMN discord_tag TEXT NOT NULL DEFAULT ''")
    trader_case_columns = [row[1] for row in cur.execute("PRAGMA table_info(trader_cases)").fetchall()]
    for column_name, sql_type in [
        ("assigned_prosecutor_id", "INTEGER"),
        ("status_color", "TEXT NOT NULL DEFAULT 'green'"),
        ("detective_name", "TEXT NOT NULL DEFAULT ''"),
        ("suspect_name", "TEXT NOT NULL DEFAULT ''"),
        ("organization", "TEXT NOT NULL DEFAULT ''"),
        ("suspect_uid", "TEXT NOT NULL DEFAULT ''"),
        ("suspect_phone", "TEXT NOT NULL DEFAULT ''"),
        ("house_info", "TEXT NOT NULL DEFAULT ''"),
        ("apartment_info", "TEXT NOT NULL DEFAULT ''"),
        ("sale_items", "TEXT NOT NULL DEFAULT ''"),
        ("amount_text", "TEXT NOT NULL DEFAULT ''"),
        ("legal_articles", "TEXT NOT NULL DEFAULT ''"),
        ("evidence_links", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ]:
        if column_name not in trader_case_columns:
            cur.execute(f"ALTER TABLE trader_cases ADD COLUMN {column_name} {sql_type}")
    cur.execute("UPDATE trader_cases SET updated_at = created_at WHERE updated_at = ''")
    witness_columns = [row[1] for row in cur.execute("PRAGMA table_info(crown_witness_posts)").fetchall()]
    for column_name, sql_type in [
        ("status_color", "TEXT NOT NULL DEFAULT 'green'"),
        ("detective_name", "TEXT NOT NULL DEFAULT ''"),
        ("detective_uid", "TEXT NOT NULL DEFAULT ''"),
        ("witness_name", "TEXT NOT NULL DEFAULT ''"),
        ("witness_uid", "TEXT NOT NULL DEFAULT ''"),
        ("organization", "TEXT NOT NULL DEFAULT ''"),
        ("phone_number", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ]:
        if column_name not in witness_columns:
            cur.execute(f"ALTER TABLE crown_witness_posts ADD COLUMN {column_name} {sql_type}")
    cur.execute("UPDATE crown_witness_posts SET updated_at = created_at WHERE updated_at = ''")
    vehicle_raid_columns = [row[1] for row in cur.execute("PRAGMA table_info(vehicle_raid_posts)").fetchall()]
    for column_name, sql_type in [
        ("detective_name", "TEXT NOT NULL DEFAULT ''"),
        ("vehicle_brand", "TEXT NOT NULL DEFAULT ''"),
        ("owner_name", "TEXT NOT NULL DEFAULT ''"),
        ("situation_description", "TEXT NOT NULL DEFAULT ''"),
        ("evidence_info", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ]:
        if column_name not in vehicle_raid_columns:
            cur.execute(f"ALTER TABLE vehicle_raid_posts ADD COLUMN {column_name} {sql_type}")
    cur.execute("UPDATE vehicle_raid_posts SET updated_at = created_at WHERE updated_at = ''")
    for row in cur.execute("SELECT id, login, uid_code FROM users").fetchall():
        uid_value = (row["uid_code"] or "").strip()
        if not uid_value:
            cur.execute("UPDATE users SET uid_code = ? WHERE id = ?", (f"UID-{row['id']}", row["id"]))
    instructor_sql = cur.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'training_instructors'"
    ).fetchone()
    instructor_sql_text = instructor_sql[0] if instructor_sql and instructor_sql[0] else ""
    if "user_id INTEGER NOT NULL UNIQUE" in instructor_sql_text:
        cur.execute("ALTER TABLE training_instructors RENAME TO training_instructors_old")
        cur.execute(
            """
            CREATE TABLE training_instructors (
                user_id INTEGER NOT NULL,
                training_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (user_id, training_id)
            )
            """
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO training_instructors(user_id, training_id, created_at)
            SELECT user_id, training_id, created_at FROM training_instructors_old
            """
        )
        cur.execute("DROP TABLE training_instructors_old")
    if cur.execute("SELECT COUNT(*) FROM users WHERE role_type = 'owner'").fetchone()[0] == 0:
        owner_rank = cur.execute("SELECT id FROM ranks ORDER BY id DESC LIMIT 1").fetchone()[0]
        cur.execute(
            """
            INSERT INTO users(login, uid_code, password_hash, first_name, last_name, avatar_url, rank_id, role_type, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'owner', ?)
            """,
            (OWNER_LOGIN, "OWNER-001", password_hash(OWNER_PASSWORD), "Habibi", "Owner", DEFAULT_AVATAR, owner_rank, now_text()),
        )
        add_log(conn, "system", "seed_owner", "Utworzono konto owner")
    conn.commit()
    conn.close()
    DB_READY = True


def parse_post(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    raw = environ["wsgi.input"].read(length).decode("utf-8")
    parsed = parse_qs(raw, keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def parse_post_multi(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    raw = environ["wsgi.input"].read(length).decode("utf-8")
    return parse_qs(raw, keep_blank_values=True)


def response_html(content, status="200 OK", headers=None):
    return status, [("Content-Type", "text/html; charset=utf-8"), *(headers or [])], [content.encode("utf-8")]


def response_bytes(content, content_type, status="200 OK", headers=None):
    return status, [("Content-Type", content_type), ("Content-Length", str(len(content))), *(headers or [])], [content]


def redirect(location, headers=None):
    return "302 Found", [("Location", location), *(headers or [])], [b""]


def current_user(environ):
    jar = cookies.SimpleCookie()
    jar.load(environ.get("HTTP_COOKIE", ""))
    token = jar.get("session_id")
    if not token or token.value not in SESSIONS:
        return None
    session = SESSIONS.get(token.value)
    if not session:
        return None
    if session["expires_at"] < datetime.now():
        SESSIONS.pop(token.value, None)
        return None
    if session.get("user_agent") != (environ.get("HTTP_USER_AGENT", "") or ""):
        SESSIONS.pop(token.value, None)
        return None
    session["expires_at"] = datetime.now() + SESSION_LIFETIME
    conn = db()
    row = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.id = ?
        """,
        (session["user_id"],),
    ).fetchone()
    conn.close()
    return row


def online_users_count():
    now = datetime.now()
    expired_tokens = [token for token, data in SESSIONS.items() if data["expires_at"] < now]
    for token in expired_tokens:
        SESSIONS.pop(token, None)
    active_user_ids = {data["user_id"] for data in SESSIONS.values()}
    return len(active_user_ids)


def online_user_ids():
    now = datetime.now()
    expired_tokens = [token for token, data in SESSIONS.items() if data["expires_at"] < now]
    for token in expired_tokens:
        SESSIONS.pop(token, None)
    return {data["user_id"] for data in SESSIONS.values()}


def instructor_training_ids(conn, user_id):
    return {
        row["training_id"]
        for row in conn.execute("SELECT training_id FROM training_instructors WHERE user_id = ?", (user_id,)).fetchall()
    }


def require_login(environ):
    user = current_user(environ)
    if not user:
        return None, redirect("/login")
    if not user["is_active"]:
        return None, response_html(login_page("To konto ma zabrany dostep."), "403 Forbidden")
    return user, None


def require_owner(environ):
    user, gate = require_login(environ)
    if gate:
        return None, gate
    if user is None:
        return None, redirect("/login")
    if user["role_type"] != "owner":
        return user, response_html(shell("Brak dostepu", "<div class='card center'><h2>Tylko owner ma dostep do tej sekcji.</h2></div>", user, "/"))
    return user, None


def session_cookie(token, secure=False, max_age=None):
    parts = [f"session_id={token}", "HttpOnly", "Path=/", "SameSite=Strict"]
    if secure:
        parts.append("Secure")
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "; ".join(parts)


def serve_static(path):
    relative = path.removeprefix("/static/").strip()
    target = (STATIC_DIR / relative).resolve()
    if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
        return response_html("Not Found", "404 Not Found")
    content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
    return response_bytes(target.read_bytes(), content_type, headers=[("Cache-Control", "public, max-age=86400")])


def serve_handlarze_file(environ):
    raw_path = (parse_qs(environ.get("QUERY_STRING", "")).get("path") or [""])[0]
    requested = unquote(raw_path).strip()
    if not requested or not is_windows_absolute_path(requested):
        return response_html("Not Found", "404 Not Found")
    target = Path(requested)
    if not target.is_file():
        return response_html("Not Found", "404 Not Found")
    content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
    headers = [
        ("Cache-Control", "no-store"),
        ("Content-Disposition", f'inline; filename="{target.name}"'),
    ]
    return response_bytes(target.read_bytes(), content_type, headers=headers)




def nav_item(path, label, current):
    active = "active" if path == current else ""
    icons = {
        "Strona Glowna": "🏠",
        "Pracownicy": "🕵️",
        "Stroje": "🥷",
        "Handlarze": "📂",
        "Swiadkowie Koronni": "🧾",
        "Auta-Napady": "🚓",
        "Archiwum": "🗃️",
        "Szkolenia": "🎓",
        "Nadaj Szkolenie": "🧠",
        "Wnioski": "📨",
        "Ustawienia": "⚙️",
        "Ustawienia Konta": "👤",
        "Logi": "📜",
    }
    icon = icons.get(label, "🛡️")
    return (
        f"<a class='nav-item {active}' href='{path}' data-sound='switch_case'>"
        f"<span class='nav-icon'>{icon}</span>"
        f"<span class='nav-copy'><span class='nav-label'>{label}</span></span>"
        f"</a>"
    )


def join_nav_items(items):
    return "".join(item for item in items if item)


def nav_toggle_button(toggle_id, expanded=False):
    expanded_text = "true" if expanded else "false"
    expanded_class = "expanded" if expanded else ""
    return (
        f"<button class='nav-expand {expanded_class}' type='button' data-nav-toggle='{toggle_id}' data-sound='menu_toggle' "
        f"aria-expanded='{expanded_text}' aria-controls='{toggle_id}' title='Pokaz lub ukryj dodatkowe zakladki'>"
        f"<span>Wiecej</span><span class='nav-expand-icon'>▾</span>"
        f"</button>"
    )


def nav_with_collapsible(home_item, primary_items, extra_items, toggle_id, force_expanded=False):
    primary_html = join_nav_items(primary_items)
    extra_html = join_nav_items(extra_items)
    if not extra_html:
        return home_item + primary_html
    expanded_class = " expanded" if force_expanded else ""
    return (
        f"<div class='nav-primary-row'>{home_item}{primary_html}</div>"
        f"<div class='nav-secondary-row'>"
        f"{nav_toggle_button(toggle_id, force_expanded)}"
        f"<div class='nav-collapsible{expanded_class}' id='{toggle_id}' data-default-expanded='false' "
        f"data-force-expanded='{'true' if force_expanded else 'false'}'>{extra_html}</div>"
        f"</div>"
    )


def nav_group(label, icon, items, toggle_id, expanded=False, force_expanded=False):
    panel_html = join_nav_items(items)
    expanded_class = " expanded" if expanded else ""
    active_class = " active" if expanded else ""
    expanded_text = "true" if expanded else "false"
    return (
        f"<div class='nav-group'>"
        f"<button class='nav-group-trigger{expanded_class}{active_class}' type='button' data-nav-toggle='{toggle_id}' "
        f"data-sound='menu_toggle' data-nav-current='{'true' if expanded else 'false'}' "
        f"aria-expanded='{expanded_text}' aria-controls='{toggle_id}'>"
        f"<span class='nav-icon'>{icon}</span>"
        f"<span class='nav-copy'><span class='nav-label'>{label}</span></span>"
        f"<span class='nav-expand-icon'>▾</span>"
        f"</button>"
        f"<div class='nav-group-panel nav-collapsible{expanded_class}' id='{toggle_id}' "
        f"data-default-expanded='{'true' if expanded else 'false'}' "
        f"data-force-expanded='{'true' if force_expanded else 'false'}'>{panel_html}</div>"
        f"</div>"
    )


def staff_search_box(input_id, info_id):
    return f"""
    <div class="stack" style="margin-bottom:16px">
        <label>Wyszukaj po imieniu i nazwisku
            <input id="{input_id}" type="search" placeholder="Wpisz imie i nazwisko pracownika">
        </label>
        <div id="{info_id}" class="muted">Wpisz imie i nazwisko, aby szybko odfiltrowac pracownikow.</div>
    </div>
    """


def staff_search_script(input_id, info_id, table_ids):
    tables_js = "[" + ",".join(f"'{table_id}'" for table_id in table_ids) + "]"
    return f"""
    <script>
    (function () {{
        const input = document.getElementById('{input_id}');
        const info = document.getElementById('{info_id}');
        const tableIds = {tables_js};
        if (!input) return;
        function update() {{
            const value = (input.value || '').trim().toLowerCase();
            let visible = 0;
            tableIds.forEach((tableId) => {{
                const table = document.getElementById(tableId);
                if (!table) return;
                const rows = table.querySelectorAll('tbody tr[data-search]');
                rows.forEach((row) => {{
                    const searchValue = (row.getAttribute('data-search') || '').toLowerCase();
                    const match = !value || searchValue.includes(value);
                    row.style.display = match ? '' : 'none';
                    if (match) visible += 1;
                }});
            }});
            if (info) {{
                info.textContent = value
                    ? ('Widoczne wyniki dla osoby: ' + visible)
                    : 'Wpisz imie i nazwisko, aby szybko odfiltrowac pracownikow.';
            }}
        }}
        input.addEventListener('input', update);
        update();
    }})();
    </script>
    """


def panel_sound_script():
    return """
    <script>
    (function () {
        if (window.__panelSoundInit) return;
        window.__panelSoundInit = true;
        var audioContext = null;

        function getContext() {
            var AudioCtor = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtor) return null;
            if (!audioContext) {
                audioContext = new AudioCtor();
            }
            if (audioContext.state === 'suspended') {
                audioContext.resume().catch(function () {});
            }
            return audioContext;
        }

        function tone(ctx, frequency, startAt, duration, volume, type) {
            var oscillator = ctx.createOscillator();
            var gain = ctx.createGain();
            oscillator.type = type || 'sine';
            oscillator.frequency.setValueAtTime(frequency, startAt);
            gain.gain.setValueAtTime(0.0001, startAt);
            gain.gain.exponentialRampToValueAtTime(Math.max(volume || 0.04, 0.0001), startAt + 0.01);
            gain.gain.exponentialRampToValueAtTime(0.0001, startAt + duration);
            oscillator.connect(gain);
            gain.connect(ctx.destination);
            oscillator.start(startAt);
            oscillator.stop(startAt + duration + 0.02);
        }

        window.playPanelSound = function (soundName) {
            var ctx = getContext();
            if (!ctx) return;
            var startAt = ctx.currentTime + 0.01;
            if (soundName === 'menu_toggle') {
                tone(ctx, 340, startAt, 0.08, 0.03, 'triangle');
                tone(ctx, 510, startAt + 0.04, 0.08, 0.035, 'triangle');
                tone(ctx, 700, startAt + 0.09, 0.12, 0.03, 'sine');
                return;
            }
            if (soundName === 'ui_press') {
                tone(ctx, 470, startAt, 0.05, 0.028, 'square');
                tone(ctx, 590, startAt + 0.03, 0.07, 0.024, 'triangle');
                return;
            }
            if (soundName === 'claim_success') {
                tone(ctx, 440, startAt, 0.12, 0.05, 'triangle');
                tone(ctx, 660, startAt + 0.08, 0.16, 0.06, 'triangle');
                tone(ctx, 880, startAt + 0.18, 0.2, 0.05, 'sine');
                return;
            }
            if (soundName === 'message_in') {
                tone(ctx, 720, startAt, 0.08, 0.045, 'sine');
                tone(ctx, 980, startAt + 0.09, 0.12, 0.04, 'sine');
                return;
            }
            if (soundName === 'switch_case') {
                tone(ctx, 520, startAt, 0.07, 0.035, 'triangle');
                tone(ctx, 620, startAt + 0.05, 0.09, 0.03, 'triangle');
                return;
            }
            tone(ctx, 560, startAt, 0.06, 0.03, 'triangle');
        };

        document.addEventListener('click', function (event) {
            var trigger = event.target.closest('[data-sound]');
            if (trigger) {
                var soundName = trigger.getAttribute('data-sound');
                if (soundName) {
                    window.playPanelSound(soundName);
                    return;
                }
            }
            var buttonLike = event.target.closest('button, .btn, summary');
            if (buttonLike) {
                window.playPanelSound('ui_press');
            }
        }, true);

        document.addEventListener('submit', function (event) {
            var form = event.target.closest('form[data-sound-submit]');
            if (form) {
                var soundName = form.getAttribute('data-sound-submit');
                if (soundName) {
                    window.playPanelSound(soundName);
                    return;
                }
            }
            window.playPanelSound('ui_press');
        }, true);

        try {
            var params = new URLSearchParams(window.location.search || '');
            var flashSound = params.get('sound');
            if (flashSound) {
                window.setTimeout(function () {
                    window.playPanelSound(flashSound);
                }, 120);
                params.delete('sound');
                var nextQuery = params.toString();
                var cleanUrl = window.location.pathname + (nextQuery ? '?' + nextQuery : '') + (window.location.hash || '');
                window.history.replaceState({}, '', cleanUrl);
            }
        } catch (error) {
        }
    })();
    </script>
    """


def topbar_behavior_script():
    return """
    <script>
    (function () {
        if (window.__panelTopbarInit) return;
        window.__panelTopbarInit = true;

        function readStoredState(storageKey, fallback) {
            try {
                var stored = window.localStorage.getItem(storageKey);
                if (stored === null) {
                    return fallback;
                }
                return stored === 'true';
            } catch (error) {
                return fallback;
            }
        }

        function writeStoredState(storageKey, value) {
            try {
                window.localStorage.setItem(storageKey, value ? 'true' : 'false');
            } catch (error) {
            }
        }

        function initNavToggle(button) {
            if (!button || button.getAttribute('data-toggle-ready') === 'true') {
                return;
            }
            var targetId = button.getAttribute('data-nav-toggle');
            if (!targetId) {
                return;
            }
            var panel = document.getElementById(targetId);
            if (!panel) {
                return;
            }
            button.setAttribute('data-toggle-ready', 'true');
            var userId = (document.body && document.body.getAttribute('data-user')) || 'anon';
            var storageKey = 'topbar-extra:' + userId + ':' + targetId;
            var isCurrentSection = button.getAttribute('data-nav-current') === 'true';
            var forced = panel.getAttribute('data-force-expanded') === 'true';
            var defaultExpanded = panel.getAttribute('data-default-expanded') === 'true';
            var expanded = forced ? true : readStoredState(storageKey, defaultExpanded);

            function render() {
                panel.classList.toggle('expanded', expanded);
                button.classList.toggle('expanded', expanded);
                button.classList.toggle('active', expanded || isCurrentSection);
                button.setAttribute('aria-expanded', expanded ? 'true' : 'false');
                panel.setAttribute('aria-hidden', expanded ? 'false' : 'true');
            }

            button.addEventListener('click', function (event) {
                event.preventDefault();
                if (!forced) {
                    expanded = !expanded;
                    writeStoredState(storageKey, expanded);
                }
                render();
            });

            render();
        }

        function initProfileToggle() {
            var profileRibbon = document.getElementById('profile-ribbon');
            var profileRestore = document.getElementById('profile-restore');
            if (!profileRibbon && !profileRestore) {
                return;
            }
            var userId = (document.body && document.body.getAttribute('data-user')) || 'anon';
            var storageKey = 'profile-ribbon-hidden:' + userId;
            var hidden = readStoredState(storageKey, false);

            function render() {
                if (profileRibbon) {
                    profileRibbon.classList.toggle('hidden', hidden);
                }
                if (profileRestore) {
                    profileRestore.classList.toggle('visible', hidden);
                }
            }

            document.querySelectorAll('[data-profile-toggle]').forEach(function (button) {
                if (button.getAttribute('data-toggle-ready') === 'true') {
                    return;
                }
                button.setAttribute('data-toggle-ready', 'true');
                button.addEventListener('click', function (event) {
                    event.preventDefault();
                    hidden = button.getAttribute('data-profile-toggle') === 'hide';
                    writeStoredState(storageKey, hidden);
                    render();
                });
            });

            render();
        }

        function init() {
            document.querySelectorAll('[data-nav-toggle]').forEach(initNavToggle);
            initProfileToggle();
        }

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', init, { once: true });
            return;
        }
        init();
    })();
    </script>
    """


def shell(title, body, user=None, current="/"):
    conn = db()
    panel_name = html.escape(setting(conn, "panel_name", "Owner Panel"))
    logo_url = public_asset_url(setting(conn, "logo_url", DEFAULT_LOGO), DEFAULT_LOGO)
    accent_value = "#cf2f3f" if user and user["role_type"] == "prokurator" else setting(conn, "accent", "#2f6df6")
    accent = html.escape(accent_value)
    site_title = html.escape(setting(conn, "site_title", "Prywatny Panel"))
    instructor_ids = instructor_training_ids(conn, user["id"]) if user else set()
    can_view_prosecutors = user_can_view_prosecutors(conn, user) if user else False
    can_view_requests = user_can_view_requests(conn, user) if user else False
    can_view_handlarze = user_can_view_all_trader_cases(conn, user) if user else False
    can_view_handlarze_archive = user_can_view_all_trader_archive(conn, user) if user else False
    can_view_witnesses = user_can_view_crown_witnesses(user) if user else False
    can_view_vehicle_raids = user_can_view_vehicle_raids(user) if user else False
    theme_primary = "rgba(222,72,88,.18)" if user and user["role_type"] == "prokurator" else "rgba(95,160,255,.18)"
    theme_secondary = "rgba(190,52,68,.13)" if user and user["role_type"] == "prokurator" else "rgba(61,130,255,.13)"
    theme_stars = "rgba(255,120,120,.22)" if user and user["role_type"] == "prokurator" else "rgba(120,170,255,.22)"
    theme_glow = "rgba(207,47,63,.12)" if user and user["role_type"] == "prokurator" else "rgba(47,109,246,.10)"
    theme_nav_border = "rgba(255,124,124,.42)" if user and user["role_type"] == "prokurator" else "rgba(109,164,255,.42)"
    theme_nav_shadow = "rgba(124,23,33,.24)" if user and user["role_type"] == "prokurator" else "rgba(23,53,114,.18)"
    theme_nav_icon_top = "rgba(255,108,108,.22)" if user and user["role_type"] == "prokurator" else "rgba(73,130,255,.22)"
    theme_nav_icon_bottom = "rgba(173,39,39,.16)" if user and user["role_type"] == "prokurator" else "rgba(39,86,173,.16)"
    theme_nav_icon_text = "#ffb3b3" if user and user["role_type"] == "prokurator" else "#8fc0ff"
    conn.close()
    layout_class = "top-layout" if user else ""
    settings_link = "/settings" if user and user["role_type"] == "owner" else "/account"
    settings_label = "Ustawienia" if user and user["role_type"] == "owner" else "Moje Konto"
    sidebar = ""
    if user:
        full_name = f"{user['first_name']} {user['last_name']}"
        online_count = online_users_count()
        role_badge = {
            "owner": "🛡️ Owner",
            "prokurator": "⚖️ Prokurator",
            "member": "🕵️ DTU",
        }.get(user["role_type"], "🕵️ DTU")
        home_nav = nav_item('/', 'Strona Glowna', current)
        staff_list_nav = nav_item('/pracownicy/lista_pracownikow.php', 'Pracownicy', current)
        outfits_nav = nav_item('/stroje', 'Stroje', current)
        traders_nav = nav_item('/handlarze', 'Handlarze', current)
        witnesses_nav = nav_item('/swiadkowie-koronni', 'Swiadkowie Koronni', current) if can_view_witnesses else ""
        vehicle_raids_nav = nav_item('/auta-napady', 'Auta-Napady', current) if can_view_vehicle_raids else ""
        archive_nav = nav_item('/handlarze/archiwum', 'Archiwum', current)
        trainings_nav = nav_item('/trainings', 'Szkolenia', current)
        assign_training_nav = nav_item('/assign-training', 'Nadaj Szkolenie', current) if instructor_ids else ""
        requests_nav = nav_item('/requests', 'Wnioski', current) if can_view_requests else ""
        settings_nav = nav_item('/settings', 'Ustawienia', current)
        account_nav = nav_item('/account', 'Ustawienia Konta', current)
        logs_nav = nav_item('/logs', 'Logi', current)
        staff_paths = {"/pracownicy/lista_pracownikow.php", "/stroje"}
        teczka_paths = {"/handlarze", "/swiadkowie-koronni", "/auta-napady"}
        trainings_paths = set()
        more_paths = {"/account"}
        staff_group = nav_group(
            "Pracownicy",
            "👮",
            [staff_list_nav, outfits_nav],
            "nav-group-staff",
            expanded=current in staff_paths,
        )
        teczka_group = nav_group(
            "Teczka",
            "🗂️",
            [traders_nav, witnesses_nav, vehicle_raids_nav],
            "nav-group-case",
            expanded=current in teczka_paths,
        )
        training_items = []
        if user["role_type"] != "prokurator":
            training_items.append(trainings_nav)
            trainings_paths.add("/trainings")
            if assign_training_nav:
                training_items.append(assign_training_nav)
                trainings_paths.add("/assign-training")
        if requests_nav:
            training_items.append(requests_nav)
            trainings_paths.add("/requests")
        trainings_group = ""
        if training_items:
            trainings_group = nav_group(
                "Szkolenia",
                "🎓",
                training_items,
                "nav-group-trainings",
                expanded=current in trainings_paths,
            )
        more_items = []
        if user["role_type"] in {"owner", "prokurator"} or can_view_handlarze_archive:
            more_items.append(archive_nav)
            more_paths.add("/handlarze/archiwum")
        if user["role_type"] == "owner":
            more_items.extend([settings_nav, account_nav, logs_nav])
            more_paths.update({"/settings", "/logs"})
        else:
            more_items.append(account_nav)
        more_group = nav_group(
            "Wiecej",
            "➕",
            more_items,
            "nav-group-more",
            expanded=current in more_paths,
        )
        menu_html = f"<div class='nav-primary-row'>{home_nav}{staff_group}{teczka_group}{trainings_group}{more_group}</div>"
        sidebar = f"""
        <header class="topbar">
            <div class="topbar-shell">
                <div class="brand-block">
                    <img class="logo" src="{logo_url}" alt="logo">
                    <div class="brand-copy">
                        <span class="brand-kicker">Detective Tactical Unit</span>
                        <strong>{panel_name}</strong>
                        <span class="brand-sub">Operacyjny panel wewnetrzny wydzialu</span>
                    </div>
                </div>
                <div class="command-strip">
                    <div class="mini-box online-box">
                        <span class="online-indicator" aria-hidden="true"></span>
                        <span>Na sluzbie</span>
                        <strong>{online_count}</strong>
                    </div>
                    <div class="mini-box role-box">
                        <span>Rola</span>
                        <strong>{role_badge}</strong>
                    </div>
                </div>
            </div>
            <div class="nav-shell">
                <nav class="menu">
                    {menu_html}
                </nav>
            </div>
            <div class="profile-restore" id="profile-restore">
                <button type="button" class="ghost-link profile-toggle-btn" data-profile-toggle="show" data-sound="ui_press">Pokaz panel</button>
            </div>
            <div class="profile-ribbon" id="profile-ribbon">
                <div class="profile-box profile-box-open">
                    <div class="profile-line">
                        <img class="tiny-avatar" src="{html.escape(user['avatar_url'])}" alt="avatar">
                        <div class="profile-text">
                            <strong>{html.escape(full_name)}</strong>
                            <span>{html.escape(display_role_type(user['role_type']))} • UID {html.escape(user['uid_code'])}</span>
                        </div>
                    </div>
                    <div class="profile-actions profile-actions-inline">
                        <button type="button" class="ghost-link profile-toggle-btn" data-profile-toggle="hide" data-sound="ui_press">Ukryj panel</button>
                        <a class="ghost-link" href="{settings_link}" data-sound="ui_press">{settings_label}</a>
                        <a class="ghost-link" href="/logout" data-sound="ui_press">Wyloguj</a>
                    </div>
                </div>
            </div>
        </header>
        """
    footer = "<footer class='site-footer'><span>© 2026 WYDZIAL / DTU. Wszelkie prawa zastrzezone.</span><span>System wewnetrzny. Nieautoryzowane kopiowanie i publikowanie zabronione.</span></footer>"
    topbar_script = topbar_behavior_script()
    sound_markup = panel_sound_script()
    return f"""<!DOCTYPE html>
    <html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{html.escape(title)} | {site_title}</title><link rel="icon" type="image/svg+xml" href="{logo_url}"><link rel="shortcut icon" href="{logo_url}">
    <style>
    :root{{--accent:{accent};--panel-line:rgba(135,190,255,.16);--panel-text:#eef5ff;--panel-muted:#8fa8c8;--panel-gold:#f7c66a;}}*{{box-sizing:border-box}}html{{scroll-behavior:smooth}}body{{margin:0;font-family:'Segoe UI',Arial,sans-serif;background:radial-gradient(circle at top left, {theme_primary}, transparent 24%),radial-gradient(circle at 85% 10%, rgba(247,198,106,.10), transparent 24%),linear-gradient(180deg,#07111f,#0d1829 48%,#09121d 100%);color:var(--panel-text);overflow-x:hidden}}
    body::before{{content:'';position:fixed;inset:0;background:linear-gradient(rgba(255,255,255,.028) 1px, transparent 1px),linear-gradient(90deg, rgba(255,255,255,.028) 1px, transparent 1px),radial-gradient(circle at 20% 20%, {theme_glow}, transparent 28%),radial-gradient(circle at 80% 0%, {theme_secondary}, transparent 26%);background-size:26px 26px,26px 26px,auto,auto;opacity:.65;animation:gridDrift 22s linear infinite;pointer-events:none}}
    body::after{{content:'';position:fixed;inset:0;background:radial-gradient(circle at center, rgba(255,255,255,.05), transparent 48%);animation:pulseGlow 9s ease-in-out infinite;pointer-events:none}}
    .wrap{{min-height:100vh;position:relative;z-index:1}}.topbar{{position:sticky;top:0;z-index:20;padding:18px 18px 0;backdrop-filter:blur(18px)}}.topbar-shell,.nav-shell,.profile-ribbon{{width:min(1380px,calc(100vw - 36px));margin:0 auto}}
    .topbar-shell{{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:18px 22px;border:1px solid var(--panel-line);border-radius:30px;background:linear-gradient(180deg,rgba(8,18,31,.88),rgba(9,19,35,.72));box-shadow:0 24px 80px rgba(0,0,0,.32), inset 0 1px 0 rgba(255,255,255,.04);animation:fadeUp .6s ease}}.brand-block{{display:flex;align-items:center;gap:16px;min-width:0}}.logo{{width:84px;height:84px;display:block;border-radius:26px;object-fit:cover;box-shadow:0 0 0 1px rgba(255,255,255,.08),0 20px 40px rgba(0,0,0,.34)}}.brand-copy{{display:grid;gap:4px}}.brand-copy strong{{font-size:1.55rem;letter-spacing:.06em;text-transform:uppercase}}.brand-kicker{{display:inline-flex;align-items:center;gap:8px;font-size:.74rem;letter-spacing:.24em;text-transform:uppercase;color:#9bb6d8}}.brand-kicker::before{{content:'🛡️';font-size:.95rem}}.brand-sub{{color:var(--panel-muted);line-height:1.5}}.command-strip{{display:flex;gap:12px;flex-wrap:wrap;justify-content:flex-end}}
    .mini-box,.profile-box,.nav-item,.card,.form-box,.welcome-card,.training-card,.stat-card{{background:linear-gradient(180deg,rgba(13,24,42,.82),rgba(7,16,30,.9));backdrop-filter:blur(14px);border:1px solid var(--panel-line);border-radius:24px;box-shadow:0 20px 44px rgba(0,0,0,.24), inset 0 1px 0 rgba(255,255,255,.03)}}.mini-box{{padding:14px 16px;color:#d7deee;animation:fadeUp .7s ease;min-width:170px}}
    .online-box,.role-box{{display:flex;align-items:center;gap:10px}}.online-box strong,.role-box strong{{margin-left:auto;color:#ffffff}}.online-indicator{{width:10px;height:10px;border-radius:50%;background:#37e56b;box-shadow:0 0 0 4px rgba(55,229,107,.14),0 0 18px rgba(55,229,107,.65);animation:onlinePulse 2.8s ease-in-out infinite}}
    .menu{{display:grid;gap:12px}}.nav-primary-row{{display:flex;align-items:flex-start;gap:12px;flex-wrap:wrap}}.nav-primary-row .nav-item,.nav-primary-row .nav-group{{flex:1;min-width:170px}}.nav-group{{display:grid;gap:12px}}.nav-group-trigger{{width:100%;padding:14px 16px;color:#d6ddf0;border:1px solid rgba(255,255,255,.06);background:rgba(28,33,47,.78);border-radius:24px;cursor:pointer;transition:.35s transform,.35s border-color,.35s box-shadow,.35s background,.35s color;display:flex;align-items:center;gap:12px;position:relative;overflow:hidden;animation:fadeUp .7s ease;min-height:72px}}.nav-group-trigger::before{{content:'';position:absolute;inset:0;background:linear-gradient(110deg, rgba(255,255,255,.06), transparent 42%, rgba(255,255,255,.04));opacity:0;transition:opacity .45s ease}}.nav-group-trigger::after{{content:'';position:absolute;inset:auto auto -50% -10%;width:160px;height:160px;background:radial-gradient(circle, rgba(247,198,106,.16), transparent 70%);opacity:0;transition:opacity .35s ease, transform .45s ease;transform:translateY(18px)}}.nav-group-trigger.active,.nav-group-trigger:hover{{border-color:{theme_nav_border};color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.08),0 14px 28px {theme_nav_shadow};background:rgba(38,45,64,.9);transform:translateY(-3px)}}.nav-group-trigger.active::before,.nav-group-trigger:hover::before{{opacity:1}}.nav-group-trigger.active::after,.nav-group-trigger:hover::after{{opacity:1;transform:none}}.nav-group-trigger .nav-expand-icon{{margin-left:auto;font-size:1.1rem;transition:transform .35s ease}}.nav-group-trigger.expanded .nav-expand-icon{{transform:rotate(180deg)}}.nav-collapsible{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;max-height:0;opacity:0;overflow:hidden;transform:translateY(-8px);transition:max-height .4s ease,opacity .3s ease,transform .3s ease}}.nav-collapsible.expanded{{max-height:720px;opacity:1;transform:none}}.nav-item{{padding:14px 16px;color:#d6ddf0;text-decoration:none;transition:.35s transform,.35s border-color,.35s box-shadow,.35s background,.35s color;display:flex;align-items:center;gap:12px;position:relative;overflow:hidden;animation:fadeUp .7s ease;min-height:72px}}.nav-item::before{{content:'';position:absolute;inset:0;background:linear-gradient(110deg, rgba(255,255,255,.06), transparent 42%, rgba(255,255,255,.04));opacity:0;transition:opacity .45s ease}}.nav-item::after{{content:'';position:absolute;inset:auto auto -50% -10%;width:160px;height:160px;background:radial-gradient(circle, rgba(247,198,106,.16), transparent 70%);opacity:0;transition:opacity .35s ease, transform .45s ease;transform:translateY(18px)}}.nav-item.active,.nav-item:hover{{border-color:{theme_nav_border};color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.08),0 14px 28px {theme_nav_shadow};background:rgba(38,45,64,.9);transform:translateY(-3px)}}.nav-item.active::before,.nav-item:hover::before{{opacity:1}}.nav-item.active::after,.nav-item:hover::after{{opacity:1;transform:none}}.nav-icon{{width:46px;height:46px;display:grid;place-items:center;border-radius:16px;background:linear-gradient(180deg, {theme_nav_icon_top}, {theme_nav_icon_bottom});color:{theme_nav_icon_text};font-size:1.35rem;box-shadow:inset 0 0 0 1px rgba(255,255,255,.08)}}.nav-copy{{display:grid;gap:5px}}.nav-label{{font-weight:800}}
    .profile-box{{padding:12px 16px;animation:fadeUp .85s ease}}.profile-box-open{{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}}.profile-line{{display:flex;align-items:center;gap:12px;padding:4px 0}}.tiny-avatar{{width:46px;height:46px;border-radius:16px;object-fit:cover}}.profile-text{{display:grid;gap:4px}}.profile-text span{{color:var(--panel-muted)}}.profile-actions{{display:grid;gap:8px;padding-top:0;animation:fadeUp .45s ease}}.profile-actions-inline{{display:flex;gap:10px;flex-wrap:wrap}}.profile-ribbon.hidden{{display:none}}.profile-restore{{display:none;margin:8px auto 0;width:min(1380px,calc(100vw - 36px))}}.profile-restore.visible{{display:block;animation:fadeUp .25s ease}}.profile-toggle-btn{{font:inherit;background:rgba(255,255,255,.025);border:1px solid rgba(255,255,255,.06)}}.ghost-link{{display:block;padding:12px 14px;color:#dbe2f5;text-decoration:none;border-radius:16px;transition:background .35s ease, transform .35s ease,border-color .35s ease;background:rgba(255,255,255,.025);border:1px solid rgba(255,255,255,.06)}}.ghost-link:hover{{background:#16263d;transform:translateY(-2px);border-color:rgba(255,255,255,.14)}}
    .main{{padding:26px 18px 40px;display:flex;justify-content:center}}.main.top-layout{{align-items:flex-start;padding-top:12px;padding-bottom:46px}}.card{{padding:24px;animation:fadeUp .85s ease}}.center{{text-align:center}}
    .welcome-card{{width:min(860px,100%);padding:42px 38px;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.28);animation:fadeUp .95s ease;position:relative;overflow:hidden;background:linear-gradient(145deg,rgba(10,27,47,.94),rgba(6,16,29,.92))}}.welcome-card::before{{content:'';position:absolute;inset:auto -10% -45% auto;width:260px;height:260px;background:radial-gradient(circle, rgba(247,198,106,.14), transparent 68%);pointer-events:none;animation:floatOrb 10s ease-in-out infinite}}.account-card{{overflow:visible}}.account-card .form-box{{width:100%;text-align:left}}.avatar-main{{width:110px;height:110px;border-radius:28px;object-fit:cover;border:3px solid var(--accent);display:block;margin:0 auto 18px;box-shadow:0 0 35px rgba(47,109,246,.3);animation:avatarLift 4.8s ease-in-out infinite}}
    .eyebrow{{letter-spacing:.18em;text-transform:uppercase;color:#96afd1;font-size:.85rem;margin:0 0 8px}}h1,h2,h3{{margin:0 0 14px}}.muted{{color:#aab2c7}}.name-main{{font-size:2.7rem;font-weight:800;margin-bottom:18px}}
    .pill{{display:inline-flex;align-items:center;gap:8px;background:rgba(247,198,106,.12);color:#fff2ca;padding:10px 16px;border-radius:999px;border:1px solid rgba(247,198,106,.18)}}.pill::before{{content:'🛡️'}}
    .section-wrap{{width:min(1380px,100%);display:grid;gap:22px;justify-items:center}}.section-wrap.top-layout{{align-content:start}}.two-col{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:20px;width:100%}}.form-box{{padding:22px;animation:fadeUp .95s ease;width:min(1380px,100%)}}
    .stack{{display:grid;gap:12px}}label{{display:grid;gap:8px;color:#e8eeff}}input,select{{width:100%;padding:13px 14px;background:#11151f;color:#fff;border:1px solid rgba(255,255,255,.1);border-radius:12px;transition:border-color .35s ease, box-shadow .35s ease, transform .35s ease}}input:focus,select:focus{{outline:none;border-color:rgba(255,255,255,.24);box-shadow:0 0 0 4px rgba(255,255,255,.05);transform:translateY(-1px)}}
    .check-grid{{display:grid;gap:10px;padding:14px;border:1px solid rgba(255,255,255,.08);border-radius:14px;background:#11151f}}
    .check-item{{display:flex;align-items:center;gap:10px;color:#dce5f8;font-weight:600}}
    .check-item input{{width:auto;margin:0;accent-color:var(--accent)}}
    button,.btn{{padding:13px 16px;border-radius:12px;border:0;background:linear-gradient(135deg,var(--accent),#163e92);color:#fff;font-weight:700;text-decoration:none;display:inline-block;cursor:pointer;transition:transform .35s ease, box-shadow .35s ease, filter .35s ease;position:relative;overflow:hidden}}button::after,.btn::after{{content:'';position:absolute;inset:-30% auto auto -30%;width:110px;height:180%;background:linear-gradient(90deg, transparent, rgba(255,255,255,.18), transparent);transform:rotate(18deg) translateX(-180px);transition:transform .8s ease}}button:hover,.btn:hover{{transform:translateY(-2px);box-shadow:0 14px 30px rgba(47,109,246,.22);filter:brightness(1.05)}}button:hover::after,.btn:hover::after{{transform:rotate(18deg) translateX(260px)}}.danger{{background:linear-gradient(135deg,#d84040,#932525)}}
    table{{width:100%;border-collapse:collapse}}th,td{{padding:12px 14px;border-bottom:1px solid rgba(255,255,255,.05);text-align:left;white-space:nowrap}}th{{color:#9ca8c7}}.table-box{{overflow:auto}}.scroll-card{{max-height:min(72vh,760px);padding-right:10px;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:rgba(121,164,255,.5) rgba(255,255,255,.04)}}.scroll-card::-webkit-scrollbar{{width:10px;height:10px}}.scroll-card::-webkit-scrollbar-track{{background:rgba(255,255,255,.04);border-radius:999px}}.scroll-card::-webkit-scrollbar-thumb{{background:linear-gradient(180deg, rgba(121,164,255,.72), rgba(59,102,196,.72));border-radius:999px;border:2px solid rgba(20,24,35,.75)}}.scroll-card::-webkit-scrollbar-thumb:hover{{background:linear-gradient(180deg, rgba(150,186,255,.92), rgba(72,119,221,.92))}}.check-cell{{text-align:center;font-size:1.1rem;font-weight:800}}.check-cell.passed{{color:#78e39a}}.check-cell.empty{{color:#6e7689}}.tabs{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}}
    .tab-title{{padding:10px 16px;border-radius:12px;background:#1a2031;color:#d7def0;border:1px solid rgba(255,255,255,.06);cursor:pointer;transition:transform .55s cubic-bezier(.16,1,.3,1),box-shadow .55s ease,border-color .55s ease,background .55s ease,color .55s ease}}.tab-title:hover{{transform:translateY(-2px);box-shadow:0 14px 26px rgba(0,0,0,.18)}}.tab-title.active{{background:linear-gradient(135deg, rgba(67,122,255,.24), rgba(28,39,68,.95));border-color:rgba(109,164,255,.35);box-shadow:0 16px 30px rgba(0,0,0,.22);color:#fff;transform:translateY(-1px)}}
    .tab-shell{{width:100%}}
    .tab-panel-grid{{display:block;width:100%}}
    .tab-panel{{display:none;width:100%;animation:tabFade .35s ease}}
    .tab-panel.active{{display:block}}
    .tab-panel.leaving{{display:none}}
    textarea{{width:100%;min-height:130px;padding:13px 14px;background:#11151f;color:#fff;border:1px solid rgba(255,255,255,.1);border-radius:12px;resize:vertical;transition:border-color .35s ease, box-shadow .35s ease, transform .35s ease}}
    textarea:focus{{outline:none;border-color:rgba(255,255,255,.24);box-shadow:0 0 0 4px rgba(255,255,255,.05);transform:translateY(-1px)}}
    .case-grid{{display:grid;gap:20px;width:100%}}
    .case-list{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}}
    .case-card{{padding:18px 20px;border-radius:20px;border:1px solid rgba(255,255,255,.08);background:linear-gradient(180deg,rgba(20,24,36,.82),rgba(15,18,29,.9));text-decoration:none;color:#eef3ff;display:grid;gap:10px;transition:transform .35s ease, box-shadow .35s ease, border-color .35s ease, background .35s ease;position:relative;overflow:hidden;animation:fadeUp .55s ease}}
    .case-card::before{{content:'';position:absolute;inset:-30% auto auto -10%;width:140px;height:180%;background:linear-gradient(90deg,transparent,rgba(255,255,255,.07),transparent);transform:rotate(18deg) translateX(-210px);transition:transform .9s ease}}
    .case-card:hover::before,.case-card.active::before{{transform:rotate(18deg) translateX(380px)}}
    .case-card:hover,.case-card.active{{transform:translateY(-4px) scale(1.01);box-shadow:0 22px 44px rgba(0,0,0,.28);border-color:rgba(255,255,255,.2);background:linear-gradient(180deg,rgba(26,31,47,.92),rgba(16,19,31,.98))}}
    .case-topline{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
    .case-status-dot{{width:14px;height:14px;border-radius:50%;flex:none;box-shadow:0 0 0 4px rgba(255,255,255,.06)}}
    .case-meta{{color:#9ca8c7;font-size:.92rem;line-height:1.55}}
    .case-layout{{display:grid;gap:18px;width:100%}}
    .case-stage{{display:grid;gap:18px;width:100%}}
    .case-hero{{padding:28px;border-radius:26px;border:1px solid rgba(255,255,255,.08);background:linear-gradient(180deg,rgba(22,28,43,.92),rgba(16,20,31,.94));position:relative;overflow:hidden;box-shadow:0 28px 70px rgba(0,0,0,.25);animation:fadeUp .65s ease}}
    .case-hero::before{{content:'';position:absolute;inset:auto -5% -45% auto;width:260px;height:260px;background:radial-gradient(circle, rgba(255,255,255,.08), transparent 68%);animation:floatOrb 11s ease-in-out infinite}}
    .case-hero-header{{display:flex;align-items:flex-start;justify-content:space-between;gap:18px;flex-wrap:wrap}}
    .case-hero-title{{display:grid;gap:10px}}
    .case-badge-row{{display:flex;gap:10px;flex-wrap:wrap}}
    .case-badge{{display:inline-flex;align-items:center;gap:8px;padding:9px 14px;border-radius:999px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08);font-weight:700}}
    .case-actions{{display:flex;gap:12px;flex-wrap:wrap}}
    .detail-stack{{display:grid;gap:16px}}
    .detail-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}}
    .detail-box{{padding:16px 18px;border-radius:18px;background:linear-gradient(180deg,rgba(255,255,255,.04),rgba(255,255,255,.025));border:1px solid rgba(255,255,255,.06);transition:transform .3s ease,border-color .3s ease,box-shadow .3s ease;animation:fadeUp .65s ease}}
    .detail-box:hover{{transform:translateY(-2px);border-color:rgba(255,255,255,.12);box-shadow:0 16px 32px rgba(0,0,0,.18)}}
    .detail-box strong{{display:block;margin-bottom:6px;color:#ffffff}}
    .status-legend{{display:grid;gap:8px}}
    .status-line{{display:flex;align-items:center;gap:10px;color:#dbe6ff}}
    .chat-shell{{display:grid;gap:14px}}
    .chat-list{{display:grid;gap:12px;max-height:560px;overflow:auto;padding-right:4px}}
    .chat-msg{{padding:14px 16px;border-radius:18px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);animation:fadeUp .45s ease}}
    .chat-msg.mine{{border-color:rgba(109,164,255,.3);background:rgba(37,63,122,.22)}}
    .chat-head{{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:8px;color:#9fb7e7;font-size:.9rem}}
    .chat-body{{white-space:pre-wrap;line-height:1.6}}
    .chat-attachment{{margin-top:12px}}
    .chat-image{{display:block;max-width:min(520px,100%);max-height:420px;border-radius:18px;border:1px solid rgba(255,255,255,.08);box-shadow:0 16px 30px rgba(0,0,0,.2);background:#0f1320}}
    .chat-video{{display:block;width:min(620px,100%);max-height:420px;border-radius:18px;border:1px solid rgba(255,255,255,.08);background:#0f1320}}
    .chat-file{{display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:14px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.08);font-weight:700}}
    .empty-state{{padding:28px;border-radius:20px;border:1px dashed rgba(255,255,255,.14);text-align:center;color:#aab2c7}}
    .action-bar{{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}}
    .inline-actions{{display:flex;gap:10px;flex-wrap:wrap}}
    .create-case-toggle{{border-radius:18px;overflow:hidden}}
    .create-case-toggle summary{{list-style:none;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:12px;font-weight:800}}
    .create-case-toggle summary::-webkit-details-marker{{display:none}}
    .create-case-toggle[open] summary{{margin-bottom:18px}}
    .witness-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px;width:100%}}
    .witness-card{{padding:22px;border-radius:22px;border:1px solid rgba(255,255,255,.07);background:linear-gradient(180deg,rgba(23,28,42,.9),rgba(15,18,30,.96));box-shadow:0 20px 48px rgba(0,0,0,.22);display:grid;gap:16px;position:relative;overflow:hidden;animation:fadeUp .65s ease}}
    .witness-card::before{{content:'';position:absolute;inset:auto -15% -45% auto;width:220px;height:220px;background:radial-gradient(circle, rgba(255,255,255,.08), transparent 68%);animation:floatOrb 12s ease-in-out infinite}}
    .witness-header{{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;flex-wrap:wrap;position:relative;z-index:1}}
    .witness-title{{display:grid;gap:8px}}
    .witness-title h3{{margin:0}}
    .witness-meta{{display:grid;gap:6px;color:#9ca8c7;font-size:.93rem}}
    .witness-gallery{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;position:relative;z-index:1}}
    .witness-gallery-item{{padding:10px;border-radius:18px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.06)}}
    .witness-gallery-item .chat-image,.witness-gallery-item .chat-video{{max-width:100%;width:100%}}
    .witness-edit-shell{{display:grid;gap:14px;position:relative;z-index:1}}
    .upload-input-hidden{{position:absolute;opacity:0;pointer-events:none;width:1px;height:1px}}
    .upload-widget{{display:grid;gap:12px}}
    .upload-zone{{position:relative;display:grid;place-items:center;min-height:182px;padding:22px;border-radius:22px;border:2px dashed rgba(255,255,255,.14);background:linear-gradient(180deg,rgba(13,16,24,.96),rgba(9,12,20,.96));cursor:pointer;overflow:hidden;transition:border-color .35s ease,box-shadow .35s ease,transform .35s ease,background .35s ease}}
    .upload-zone::before{{content:'';position:absolute;inset:0;background:radial-gradient(circle at top, rgba(255,255,255,.05), transparent 58%);pointer-events:none}}
    .upload-zone:hover{{transform:translateY(-2px);border-color:rgba(133,178,255,.34);box-shadow:0 20px 44px rgba(0,0,0,.22)}}
    .upload-zone.dragover{{border-color:rgba(133,178,255,.58);background:linear-gradient(180deg,rgba(20,28,46,.98),rgba(10,14,24,.98));box-shadow:0 24px 50px rgba(24,55,120,.24)}}
    .upload-zone.disabled{{cursor:not-allowed;opacity:.7}}
    .upload-copy{{position:relative;z-index:1;display:grid;justify-items:center;gap:8px;text-align:center;color:#dce5fb}}
    .upload-icon{{width:58px;height:58px;border-radius:18px;display:grid;place-items:center;font-size:1.9rem;background:linear-gradient(180deg, rgba(255,255,255,.12), rgba(255,255,255,.04));box-shadow:inset 0 0 0 1px rgba(255,255,255,.08)}}
    .upload-copy strong{{font-size:1.05rem}}
    .upload-copy span{{color:#9ba8c9;line-height:1.6}}
    .upload-meta{{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;color:#aab2c7;font-size:.94rem}}
    .upload-list{{display:grid;gap:10px}}
    .upload-item{{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 14px;border-radius:14px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07)}}
    .upload-item-name{{font-weight:700;color:#eef3ff;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
    .upload-item-size{{color:#8fa0c7;font-size:.9rem}}
    .upload-remove{{padding:8px 10px;border-radius:10px;border:1px solid rgba(255,255,255,.1);background:rgba(216,64,64,.18);color:#ffd5d5;font-weight:700;cursor:pointer;transition:transform .3s ease,background .3s ease,border-color .3s ease}}
    .upload-remove:hover{{transform:translateY(-1px);background:rgba(216,64,64,.26);border-color:rgba(255,255,255,.18)}}
    .login-page{{min-height:100vh;display:grid;place-items:center;padding:20px;position:relative;overflow:hidden}}
    .login-page::before{{content:'';position:absolute;inset:auto auto 12% 8%;width:260px;height:260px;border-radius:50%;background:radial-gradient(circle, rgba(47,109,246,.24), transparent 68%);filter:blur(6px);animation:auroraFloat 6s ease-in-out infinite}}
    .login-page::after{{content:'';position:absolute;inset:10% 10% auto auto;width:180px;height:180px;border-radius:50%;background:radial-gradient(circle, rgba(255,255,255,.12), transparent 72%);animation:auroraFloat 7.5s ease-in-out infinite reverse}}
    .login-card{{width:min(470px,100%);background:linear-gradient(180deg, rgba(18,24,38,.97), rgba(15,20,32,.95));border:1px solid rgba(78,120,220,.26);border-radius:28px;padding:38px;text-align:center;box-shadow:0 30px 90px rgba(0,0,0,.35);animation:loginPop .7s cubic-bezier(.16,1,.3,1);position:relative;overflow:hidden}}
    .login-card::before{{content:'';position:absolute;inset:0 0 auto 0;height:180px;background:linear-gradient(180deg, rgba(47,109,246,.18), transparent);pointer-events:none}}
    .login-badge-wrap{{position:relative;width:132px;height:132px;margin:0 auto 18px;display:grid;place-items:center;animation:badgeArrival .95s cubic-bezier(.16,1,.3,1)}}
    .login-badge-wrap::before{{content:'';position:absolute;inset:4px;border-radius:34px;background:radial-gradient(circle, rgba(47,109,246,.26), rgba(47,109,246,.04) 58%, transparent 72%);filter:blur(2px);animation:badgePulse 2.8s ease-in-out infinite}}
    .login-badge-wrap::after{{content:'';position:absolute;inset:-8px;border:1px solid rgba(132,176,255,.22);border-radius:40px;animation:ringSpin 9s linear infinite}}
    .login-badge{{width:96px;height:96px;border-radius:28px;display:block;object-fit:cover;border:2px solid rgba(69,123,255,.7);box-shadow:0 0 34px rgba(47,109,246,.35), inset 0 0 20px rgba(255,255,255,.08);animation:floatBadge 3.6s ease-in-out infinite;position:relative;z-index:1}}
    .login-copy{{display:grid;gap:10px;margin-bottom:18px;animation:copyFade .95s ease}}
    .verify-note{{padding:12px 14px;border-radius:16px;background:rgba(44,224,94,.08);border:1px solid rgba(44,224,94,.18);color:#dff9e8;font-size:.96rem;line-height:1.55}}
    .verify-note strong{{color:#ffffff}}
    .msg{{padding:12px 14px;border-radius:12px;background:rgba(216,64,64,.16);color:#ffc1c1;margin-bottom:14px}}
    .login-form{{animation:formReveal 1.05s ease}}
    .member-hero{{display:grid;gap:20px;justify-items:center;text-align:center;padding:34px 26px;animation:fadeUp .55s ease}}
    .member-stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;width:100%}}
    .stat-card{{padding:18px;text-align:center;transition:transform .45s ease,box-shadow .45s ease,border-color .45s ease}}.stat-card:hover{{transform:translateY(-4px);box-shadow:0 18px 35px rgba(0,0,0,.24);border-color:rgba(109,164,255,.3)}}
    .stat-number{{font-size:2rem;font-weight:800;color:#fff}}.training-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px;width:100%}}
    .training-card{{padding:22px;position:relative;overflow:hidden;transition:transform .45s ease, box-shadow .45s ease, border-color .45s ease;animation:fadeUp .95s ease}}
    .training-card::before{{content:'';position:absolute;inset:auto -20% -60% auto;width:180px;height:180px;background:radial-gradient(circle, rgba(47,109,246,.18), transparent 70%)}}.training-card:hover{{transform:translateY(-5px);box-shadow:0 22px 40px rgba(0,0,0,.28);border-color:rgba(47,109,246,.35)}}
    .training-index{{display:inline-flex;width:34px;height:34px;border-radius:50%;align-items:center;justify-content:center;background:rgba(47,109,246,.16);color:#9fc0ff;font-weight:800;margin-bottom:14px}}
    .training-meta{{font-size:.92rem;color:#9ca8c7}}.person-line{{display:flex;align-items:center;gap:10px}}.person-dot{{width:10px;height:10px;border-radius:50%;flex:none}}.person-dot.online{{background:#37e56b;box-shadow:0 0 0 4px rgba(55,229,107,.14),0 0 18px rgba(55,229,107,.45)}}.person-dot.offline{{background:#e14d4d;box-shadow:0 0 0 4px rgba(225,77,77,.12),0 0 18px rgba(225,77,77,.28)}}.rank-chip{{display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border-radius:999px;background:rgba(255,255,255,.06);color:#e7edff;font-weight:700}}
    .hero-sub{{max-width:640px;color:#aab2c7;line-height:1.7}}.site-footer{{width:min(1380px,100%);display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;padding:4px 8px 8px;color:#7f8aa8;font-size:.85rem}}
    @keyframes fadeUp{{from{{opacity:0;transform:translateY(18px)}}to{{opacity:1;transform:none}}}}
    @keyframes pulseGlow{{0%,100%{{opacity:.38}}50%{{opacity:.72}}}}
    @keyframes onlinePulse{{0%,100%{{transform:scale(1);opacity:1}}50%{{transform:scale(1.08);opacity:.86}}}}
    @keyframes gridDrift{{from{{transform:translateY(0)}}to{{transform:translateY(26px)}}}}
    @keyframes floatOrb{{0%,100%{{transform:translate3d(0,0,0)}}50%{{transform:translate3d(-18px,-12px,0)}}}}
    @keyframes avatarLift{{0%,100%{{transform:translateY(0)}}50%{{transform:translateY(-6px)}}}}
    @keyframes loginPop{{0%{{opacity:0;transform:translateY(24px) scale(.96)}}60%{{opacity:1;transform:translateY(-4px) scale(1.01)}}100%{{opacity:1;transform:none}}}}
    @keyframes floatBadge{{0%,100%{{transform:translateY(0)}}50%{{transform:translateY(-8px)}}}}
    @keyframes auroraFloat{{0%,100%{{transform:translate3d(0,0,0)}}50%{{transform:translate3d(12px,-12px,0)}}}}
    @keyframes badgeArrival{{0%{{opacity:0;transform:translateY(-18px) scale(.88)}}100%{{opacity:1;transform:none}}}}
    @keyframes badgePulse{{0%,100%{{opacity:.55;transform:scale(.96)}}50%{{opacity:1;transform:scale(1.04)}}}}
    @keyframes ringSpin{{from{{transform:rotate(0deg)}}to{{transform:rotate(360deg)}}}}
    @keyframes copyFade{{0%{{opacity:0;transform:translateY(12px)}}100%{{opacity:1;transform:none}}}}
    @keyframes formReveal{{0%{{opacity:0;transform:translateY(18px)}}100%{{opacity:1;transform:none}}}}
    @keyframes tabFade{{0%{{opacity:0;transform:translateY(14px)}}100%{{opacity:1;transform:none}}}}
    @media (max-width:1100px){{.topbar-shell{{display:grid}}.command-strip{{justify-content:flex-start}}.profile-box-open{{align-items:flex-start}}}}
    @media (max-width:900px){{.topbar{{padding:12px 12px 0}}.topbar-shell,.nav-shell,.profile-ribbon{{width:min(100%,calc(100vw - 24px))}}.brand-block{{align-items:flex-start}}.logo{{width:72px;height:72px;border-radius:22px}}.brand-copy strong{{font-size:1.2rem}}.nav-primary-row .nav-item,.nav-primary-row .nav-group{{min-width:calc(50% - 6px)}}.main{{padding:18px 12px 28px}}.main.top-layout{{padding-top:8px;padding-bottom:28px}}.site-footer{{justify-content:center;text-align:center}}.case-grid{{grid-template-columns:1fr}}.profile-actions-inline{{width:100%}}}}
    @media (max-width:640px){{.nav-primary-row .nav-item,.nav-primary-row .nav-group,.nav-collapsible .nav-item{{min-width:100%}}.command-strip{{display:grid}}.profile-box-open{{display:grid}}.name-main{{font-size:2rem}}}}
    </style></head><body data-user="{user['id'] if user else ''}"><!-- {AUTHOR_SIGNATURE} --><div class="wrap">{sidebar}<main class="main {layout_class}"><div class="section-wrap {layout_class}">{body}{footer}</div></main></div>{topbar_script}{sound_markup}</body></html>"""


def login_page(message=""):
    conn = db()
    panel_name = html.escape(setting(conn, "panel_name", "WYDZIAL"))
    logo_url = public_asset_url(setting(conn, "logo_url", DEFAULT_LOGO), DEFAULT_LOGO)
    conn.close()
    msg = f"<div class='msg'>{html.escape(message)}</div>" if message else ""
    body = f"""
    <div class="login-page"><div class="login-card">
    <div class="login-badge-wrap"><img class="login-badge" src="{logo_url}" alt="logo serwera"></div>
    <div class="login-copy">
        <p class="eyebrow">Panel dostepowy</p><h1>{panel_name}</h1><p class="muted">Zaloguj sie, aby wejsc do prywatnego systemu.</p>
        <div class="verify-note"><strong>Trwa spokojna weryfikacja dostepu.</strong><br>Potwierdz swoje dane, a system bezpiecznie przepusci Cie dalej do panelu serwera.</div>
    </div>
    {msg}
    <form method="post" action="/login" class="stack login-form">
        <label>Login<input name="login" required></label>
        <label>Haslo<input name="password" type="password" required></label>
        <button type="submit">Zaloguj sie</button>
    </form></div></div>
    """
    return shell("Logowanie", body)


def login_loading_page(user_row):
    conn = db()
    panel_name = html.escape(setting(conn, "panel_name", "WYDZIAL"))
    logo_url = public_asset_url(setting(conn, "logo_url", DEFAULT_LOGO), DEFAULT_LOGO)
    conn.close()
    full_name = html.escape(f"{user_row['first_name']} {user_row['last_name']}")
    uid_value = html.escape(user_row["uid_code"])
    return f"""<!DOCTYPE html>
    <html lang="pl">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Weryfikacja | {panel_name}</title><link rel="icon" type="image/svg+xml" href="{logo_url}"><link rel="shortcut icon" href="{logo_url}">
    <style>
    *{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at top, rgba(33,87,200,.18), transparent 28%), #05070d;color:#eef3ff;font-family:'Segoe UI',Arial,sans-serif;overflow:hidden}}
    body::before{{content:'';position:fixed;inset:0;background:radial-gradient(circle, rgba(255,255,255,.45) 1px, transparent 1.7px),radial-gradient(circle, rgba(65,120,255,.22) 1px, transparent 2px);background-size:90px 90px,130px 130px;background-position:0 0,18px 26px;opacity:.55;animation:stars 24s linear infinite}}
    .loader-card{{width:min(420px,92vw);padding:40px 34px;border-radius:30px;background:linear-gradient(180deg, rgba(11,16,28,.96), rgba(7,11,20,.94));border:1px solid rgba(87,138,255,.22);box-shadow:0 40px 100px rgba(0,0,0,.45);text-align:center;position:relative;overflow:hidden}}
    .loader-card::before{{content:'';position:absolute;inset:0 0 auto 0;height:160px;background:linear-gradient(180deg, rgba(38,106,255,.16), transparent)}}
    .loader-logo{{width:108px;height:108px;border-radius:50%;object-fit:cover;display:block;margin:0 auto 22px;border:3px solid rgba(87,138,255,.55);box-shadow:0 0 28px rgba(38,106,255,.38)}}
    .loader-title{{font-size:2rem;font-weight:800;margin:0 0 8px}}
    .loader-sub{{margin:0 0 22px;color:#aeb9d6;line-height:1.6}}
    .loader-uid{{display:inline-flex;align-items:center;gap:8px;padding:10px 16px;border-radius:999px;background:rgba(255,255,255,.06);margin-bottom:22px}}
    .loader-uid::before{{content:'';width:10px;height:10px;border-radius:50%;background:#36e36a;box-shadow:0 0 16px rgba(54,227,106,.7)}}
    .progress-shell{{height:8px;border-radius:999px;background:rgba(255,255,255,.08);overflow:hidden;margin:14px 0 16px}}
    .progress-bar{{height:100%;width:100%;transform-origin:left center;animation:loadBar 4s linear forwards;background:linear-gradient(90deg, #1b69ff, #63c4ff)}}
    .loader-dots{{display:flex;justify-content:center;gap:8px;margin-top:12px}}
    .loader-dots span{{width:7px;height:7px;border-radius:50%;background:rgba(255,255,255,.2);animation:dotPulse 1.2s ease-in-out infinite}}
    .loader-dots span:nth-child(2){{animation-delay:.18s}}.loader-dots span:nth-child(3){{animation-delay:.36s}}.loader-dots span:nth-child(4){{animation-delay:.54s}}
    @keyframes loadBar{{from{{transform:scaleX(0)}}to{{transform:scaleX(1)}}}}
    @keyframes dotPulse{{0%,100%{{opacity:.25;transform:scale(.9)}}50%{{opacity:1;transform:scale(1.1)}}}}
    @keyframes stars{{from{{transform:translateY(0)}}to{{transform:translateY(40px)}}}}
    </style>
    </head>
    <body>
    <div class="loader-card">
        <img class="loader-logo" src="{logo_url}" alt="logo">
        <div class="loader-title">Witaj, {full_name}</div>
        <p class="loader-sub">Trwa ladne przygotowanie panelu i weryfikacja numeru odznaki. Za chwile wejdziesz do systemu.</p>
        <div class="loader-uid">{uid_value}</div>
        <div class="progress-shell"><div class="progress-bar"></div></div>
        <div style="letter-spacing:.2em;text-transform:uppercase;color:#8f9ab8;font-size:.8rem">Weryfikacja numeru odznaki...</div>
        <div class="loader-dots"><span></span><span></span><span></span><span></span></div>
    </div>
    <script>
    setTimeout(function () {{
        window.location.href = "/";
    }}, 4000);
    </script>
    </body>
    </html>"""


def home_page(user):
    full_name = f"{user['first_name']} {user['last_name']}"
    headline_badge = "Prokurator" if user["role_type"] == "prokurator" else html.escape(user["rank_name"])
    body = f"""
    <div class="welcome-card">
        <img class="avatar-main" src="{html.escape(user['avatar_url'])}" alt="avatar">
        <p class="eyebrow">Detective Tactical Unit</p>
        <div class="name-main">{html.escape(full_name)}</div>
        <div class="pill">{headline_badge}</div>
        <p class="hero-sub">🛡️ Panel operacyjny DTU jest gotowy. Masz szybki dostep do spraw, szkolen, archiwum i narzedzi wewnetrznych w nowym, bardziej taktycznym widoku.</p>
    </div>
    """
    return shell("Strona Glowna", body, user, "/")


def users_page(user):
    conn = db()
    users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.role_type != 'owner'
        ORDER BY users.id ASC
        """
    ).fetchall()
    ranks = conn.execute("SELECT * FROM ranks ORDER BY id ASC").fetchall()
    conn.close()
    rank_options = "".join(f"<option value='{row['id']}'>{html.escape(row['name'])}</option>" for row in ranks)
    user_options = "".join(
        f"<option value='{row['login']}'>{html.escape(row['first_name'])} {html.escape(row['last_name'])} ({html.escape(row['login'])})</option>"
        for row in users
        if row["role_type"] == "member"
    )
    search_box = staff_search_box("owner_staff_search", "owner_staff_search_info")
    search_script = staff_search_script("owner_staff_search", "owner_staff_search_info", ["owner_staff_table"])
    rows = "".join(
        f"<tr data-search='{html.escape((row['first_name'] + ' ' + row['last_name']).strip())}'><td>{html.escape(row['login'])}</td><td>{html.escape(row['first_name'])} {html.escape(row['last_name'])}</td><td>{'-' if row['role_type'] == 'prokurator' else html.escape(row['rank_name'])}</td><td>{html.escape(display_role_type(row['role_type']))}</td><td>{'Aktywne' if row['is_active'] else 'Zabrany dostep'}</td></tr>"
        for row in users
    )
    body = f"""
    <div class="two-col">
        <div class="form-box">
            <h2>Dodaj konto</h2>
            <form method="post" action="/users/create" class="stack">
                <label>Login<input name="login" required></label>
                <label>UID<input name="uid_code" required></label>
                <label>Imie<input name="first_name" required></label>
                <label>Nazwisko<input name="last_name" required></label>
                <label>Haslo startowe<input name="password" required></label>
                <label>Avatar URL<input name="avatar_url" value="{DEFAULT_AVATAR}" required></label>
                <label>Ranga<select name="rank_id">{rank_options}</select></label>
                <label>Typ konta<select name="role_type"><option value="dtu">DTU</option><option value="prokurator">prokurator</option><option value="owner">owner</option></select></label>
                <button type="submit">Utworz konto</button>
            </form>
        </div>
        <div class="form-box">
            <h2>Zarzadzanie dostepem</h2>
            <form method="post" action="/users/access" class="stack">
                <label>Login<input name="login" required></label>
                <label>Akcja<select name="action_type"><option value="disable">Zabierz dostep</option><option value="enable">Przywroc dostep</option><option value="delete">Usun konto</option><option value="reset_password">Resetuj haslo</option></select></label>
                <label>Nowe haslo przy resecie<input name="password"></label>
                <button type="submit">Wykonaj</button>
            </form>
            <p class="muted">Owner moze usuwac konta i odbierac dostep. Hasla nie sa pokazywane, tylko resetowane.</p>
        </div>
    </div>
    <div class="form-box">
        <h2>Zmien range pracownika</h2>
        <form method="post" action="/users/rank" class="stack">
            <label>Pracownik<select name="login" required>{user_options}</select></label>
            <label>Nowa ranga<select name="rank_id" required>{rank_options}</select></label>
            <button type="submit">Zmien range</button>
        </form>
        <p class="muted">Owner moze tutaj zmienic range tylko kontom typu DTU. Prokurator nie ma rangi.</p>
    </div>
    <div class="form-box table-box scroll-card">
        <h2>Lista pracownikow</h2>
        {search_box}
        <table id="owner_staff_table"><thead><tr><th>Login</th><th>Osoba</th><th>Ranga</th><th>Typ</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table>
    </div>
    {search_script}
    """
    return shell("Pracownicy", body, user, "/pracownicy/lista_pracownikow.php")


def member_staff_page(user):
    conn = db()
    trainings = conn.execute("SELECT * FROM trainings ORDER BY id DESC").fetchall()
    users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
        ORDER BY ranks.id DESC, users.last_name ASC, users.first_name ASC
        """
    ).fetchall()
    staff_total = conn.execute("SELECT COUNT(*) FROM users WHERE is_active = 1").fetchone()[0]
    conn.close()
    active_ids = online_user_ids()
    training_headers = "".join(f"<th>{html.escape(row['name'])}</th>" for row in trainings)
    search_box = staff_search_box("member_staff_search", "member_staff_search_info")
    search_script = staff_search_script("member_staff_search", "member_staff_search_info", ["member_staff_table", "member_prosecutor_table"])
    rows = []
    for index, member in enumerate(users, start=1):
        dot_class = "online" if member["id"] in active_ids else "offline"
        checks = "".join("<td class='check-cell'>✓</td>" for _ in trainings)
        rows.append(
            f"""
            <tr data-search="{html.escape((member['first_name'] + ' ' + member['last_name']).strip())}">
                <td>{index}</td>
                <td><div class="person-line"><span class="person-dot {dot_class}"></span><strong>{html.escape(member['first_name'])} {html.escape(member['last_name'])}</strong></div><div class="training-meta">Login: {html.escape(member['login'])}</div><div class="training-meta">UID: {html.escape(member['uid_code'])}</div><div class="training-meta">Ranga: {html.escape(member['rank_name'])}</div></td>
                <td><span class="rank-chip">{html.escape(member['rank_name'])}</span></td>
                {checks}
            </tr>
            """
        )
    rows_html = "".join(rows)
    full_name = f"{user['first_name']} {user['last_name']}"
    body = f"""
    <section class="welcome-card member-hero">
        <img class="avatar-main" src="{html.escape(user['avatar_url'])}" alt="avatar">
        <p class="eyebrow">Panel pracownika</p>
        <h1 class="name-main" style="font-size:2.8rem">{html.escape(full_name)}</h1>
        <p class="hero-sub">W tym miejscu widzisz swoje szkolenia, aktywnych pracownikow i szybki dostep do najwazniejszych informacji. Wszystko jest wycentrowane i gotowe pod dalsze rozbudowanie.</p>
        <div class="member-stats">
            <article class="stat-card">
                <div class="training-meta">Twoja ranga</div>
                <div class="stat-number" style="font-size:1.35rem">{html.escape(user['rank_name'])}</div>
            </article>
            <article class="stat-card">
                <div class="training-meta">Szkolen w panelu</div>
                <div class="stat-number">{len(trainings)}</div>
            </article>
            <article class="stat-card">
                <div class="training-meta">Aktywnych kont</div>
                <div class="stat-number">{staff_total}</div>
            </article>
        </div>
    </section>
    <section class="form-box table-box scroll-card" style="width:min(1080px,100%);margin:0 auto;">
        <h2>Lista pracownikow i szkolen</h2>
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>Pracownik</th>
                    <th>Stopien</th>
                    {training_headers}
                </tr>
            </thead>
            <tbody>
                {rows_html or "<tr><td colspan='99'>Brak pracownikow</td></tr>"}
            </tbody>
        </table>
    </section>
    """
    return shell("Panel Pracownika", body, user, "/pracownicy/lista_pracownikow.php")


def member_staff_page_v2(user):
    conn = db()
    can_view_prosecutors = user_can_view_prosecutors(conn, user)
    trainings = conn.execute("SELECT * FROM trainings ORDER BY id DESC").fetchall()
    users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type = 'member'
        ORDER BY ranks.id DESC, users.last_name ASC, users.first_name ASC
        """
    ).fetchall()
    prosecutor_users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type = 'prokurator'
        ORDER BY ranks.id DESC, users.last_name ASC, users.first_name ASC
        """
    ).fetchall()
    passed_pairs = {
        (row["user_id"], row["training_id"])
        for row in conn.execute("SELECT user_id, training_id FROM training_passes").fetchall()
    }
    conn.close()
    active_ids = online_user_ids()
    training_headers = "".join(f"<th>{html.escape(row['name'])}</th>" for row in trainings)
    search_box = staff_search_box("member_staff_search_v2", "member_staff_search_info_v2")
    search_script = staff_search_script("member_staff_search_v2", "member_staff_search_info_v2", ["member_staff_table", "member_prosecutor_table"])
    rows = []
    for index, member in enumerate(users, start=1):
        dot_class = "online" if member["id"] in active_ids else "offline"
        checks = "".join(
            "<td class='check-cell passed'>✓</td>" if (member["id"], training["id"]) in passed_pairs else "<td class='check-cell empty'>-</td>"
            for training in trainings
        )
        rows.append(
            f"""
            <tr data-search="{html.escape((member['first_name'] + ' ' + member['last_name']).strip())}">
                <td>{index}</td>
                <td><div class="person-line"><span class="person-dot {dot_class}"></span><strong>{html.escape(member['first_name'])} {html.escape(member['last_name'])}</strong></div><div class="training-meta">Login: {html.escape(member['login'])}</div><div class="training-meta">UID: {html.escape(member['uid_code'])}</div><div class="training-meta">Ranga: {html.escape(member['rank_name'])}</div></td>
                <td><span class="rank-chip">{html.escape(member['rank_name'])}</span></td>
                {checks}
            </tr>
            """
        )
    prosecutor_rows = []
    for index, member in enumerate(prosecutor_users, start=1):
        dot_class = "online" if member["id"] in active_ids else "offline"
        prosecutor_rows.append(
            f"""
            <tr data-search="{html.escape((member['first_name'] + ' ' + member['last_name']).strip())}">
                <td>{index}</td>
                <td><div class="person-line"><span class="person-dot {dot_class}"></span><strong>{html.escape(member['first_name'])} {html.escape(member['last_name'])}</strong></div></td>
                <td>{html.escape(member['uid_code'])}</td>
                <td>{html.escape(member['login'])}</td>
            </tr>
            """
        )
    full_name = f"{user['first_name']} {user['last_name']}"
    prosecutor_section = ""
    if can_view_prosecutors:
        prosecutor_section = f"""
        <section class="form-box table-box scroll-card">
            <h2>Lista prokuratorow</h2>
            <table id="member_prosecutor_table">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Osoba</th>
                        <th>UID</th>
                        <th>Login</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join(prosecutor_rows) or "<tr><td colspan='4'>Brak kont typu prokurator</td></tr>"}
                </tbody>
            </table>
        </section>
        """
    body = f"""
    <section class="welcome-card member-hero">
        <img class="avatar-main" src="{html.escape(user['avatar_url'])}" alt="avatar">
        <p class="eyebrow">Witaj w systemie</p>
        <h1 class="name-main" style="font-size:2.8rem">{html.escape(full_name)}</h1>
        <div class="pill">{html.escape(user['rank_name'])}</div>
    </section>
    <section class="form-box table-box scroll-card">
            <h2>Lista DTU i szkolen</h2>
        {search_box}
        <table id="member_staff_table">
            <thead>
                <tr>
                    <th>#</th>
                    <th>Pracownik</th>
                    <th>Stopien</th>
                    {training_headers}
                </tr>
            </thead>
            <tbody>
                {"".join(rows) or "<tr><td colspan='99'>Brak pracownikow</td></tr>"}
            </tbody>
        </table>
    </section>
    {prosecutor_section}
    {search_script}
    """
    return shell("Panel Pracownika", body, user, "/pracownicy/lista_pracownikow.php")


def prosecutor_staff_page(user):
    conn = db()
    member_users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type = 'member'
        ORDER BY ranks.id DESC, users.last_name ASC, users.first_name ASC
        """
    ).fetchall()
    prosecutor_users = conn.execute(
        """
        SELECT users.*, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type = 'prokurator'
        ORDER BY ranks.id DESC, users.last_name ASC, users.first_name ASC
        """
    ).fetchall()
    conn.close()
    active_ids = online_user_ids()
    search_box = staff_search_box("prosecutor_staff_search", "prosecutor_staff_search_info")
    search_script = staff_search_script("prosecutor_staff_search", "prosecutor_staff_search_info", ["prosecutor_member_table", "prosecutor_staff_table"])
    member_rows = []
    for index, member in enumerate(member_users, start=1):
        dot_class = "online" if member["id"] in active_ids else "offline"
        member_rows.append(
            f"""
            <tr data-search="{html.escape((member['first_name'] + ' ' + member['last_name']).strip())}">
                <td>{index}</td>
                <td><div class="person-line"><span class="person-dot {dot_class}"></span><strong>{html.escape(member['first_name'])} {html.escape(member['last_name'])}</strong></div><div class="training-meta">Login: {html.escape(member['login'])}</div></td>
                <td>{html.escape(member['uid_code'])}</td>
                <td><span class="rank-chip">{html.escape(member['rank_name'])}</span></td>
            </tr>
            """
        )
    prosecutor_rows = []
    for index, member in enumerate(prosecutor_users, start=1):
        dot_class = "online" if member["id"] in active_ids else "offline"
        prosecutor_rows.append(
            f"""
            <tr data-search="{html.escape((member['first_name'] + ' ' + member['last_name']).strip())}">
                <td>{index}</td>
                <td><div class="person-line"><span class="person-dot {dot_class}"></span><strong>{html.escape(member['first_name'])} {html.escape(member['last_name'])}</strong></div><div class="training-meta">Login: {html.escape(member['login'])}</div></td>
                <td>{html.escape(member['uid_code'])}</td>
                <td><span class="rank-chip">none</span></td>
            </tr>
            """
        )
    full_name = f"{user['first_name']} {user['last_name']}"
    body = f"""
    <section class="welcome-card member-hero">
        <img class="avatar-main" src="{html.escape(user['avatar_url'])}" alt="avatar">
        <p class="eyebrow">Panel prokuratora</p>
        <h1 class="name-main" style="font-size:2.8rem">{html.escape(full_name)}</h1>
        <p class="hero-sub">Tutaj mozesz rozwinac strukture GOV i sprawdzic osoby z DTU. W srodku widzisz wszystkie konta DTU oraz prokuratorow.</p>
    </section>
    <section class="form-box table-box scroll-card">
        <style>
        .org-tree{{display:grid;gap:14px}}
        .org-node{{border:1px solid rgba(255,255,255,.06);border-radius:20px;background:rgba(255,255,255,.02);overflow:hidden}}
        .org-node summary{{list-style:none;cursor:pointer;padding:18px 20px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}}
        .org-node summary::-webkit-details-marker{{display:none}}
        .org-content{{padding:0 18px 18px;display:grid;gap:18px}}
        </style>
        <h2>Struktura pracownikow</h2>
        {search_box}
        <div class="org-tree">
            <details class="org-node" open>
                <summary>GOV</summary>
                <div class="org-content">
                    <details class="org-node" open>
                        <summary>DTU</summary>
                        <div class="org-content">
                            <div>
                                <h3>DTU</h3>
                                <table id="prosecutor_member_table">
                                    <thead>
                                        <tr>
                                            <th>#</th>
                                            <th>Osoba</th>
                                            <th>UID</th>
                                            <th>Ranga</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {"".join(member_rows) or "<tr><td colspan='4'>Brak kont typu DTU</td></tr>"}
                                    </tbody>
                                </table>
                            </div>
                            <div>
                                <h3>Prokurator</h3>
                                <table id="prosecutor_staff_table">
                                    <thead>
                                        <tr>
                                            <th>#</th>
                                            <th>Osoba</th>
                                            <th>UID</th>
                                            <th>Ranga</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {"".join(prosecutor_rows) or "<tr><td colspan='4'>Brak kont typu prokurator</td></tr>"}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </details>
                </div>
            </details>
        </div>
    </section>
    {search_script}
    """
    return shell("Pracownicy", body, user, "/pracownicy/lista_pracownikow.php")


def outfits_page(user):
    conn = db()
    rank_row = conn.execute("SELECT id, name FROM ranks WHERE id = ?", (user["rank_id"],)).fetchone()
    outfit = rank_outfit_data(conn, user["rank_id"])
    all_rank_rows = conn.execute("SELECT id, name FROM ranks ORDER BY id ASC").fetchall() if user["role_type"] == "owner" else []
    owner_preview_entries = []
    for row in all_rank_rows:
        row_outfit = rank_outfit_data(conn, row["id"])
        owner_preview_entries.append(
            (
                row["name"],
                row_outfit["name"] or "-",
                "Tak" if (row_outfit["image_url"] or "").strip() else "Nie",
            )
        )
    conn.close()
    rank_name = rank_row["name"] if rank_row else "Twoja ranga"
    outfit_name = (outfit["name"] or "").strip() or f"Stroj dla rangi {rank_name}"
    image_url = normalize_external_url(outfit["image_url"])
    image_markup = (
        f"<img class='chat-image' src='{html.escape(image_url)}' alt='{html.escape(outfit_name)}' style='max-width:min(680px,100%);margin:0 auto'>"
        if image_url
        else "<div class='empty-state'>Owner nie ustawil jeszcze zdjecia stroju dla tej rangi.</div>"
    )
    details_markup = html.escape(outfit["details"]).replace("\n", "<br>") if (outfit["details"] or "").strip() else "Brak dodatkowych informacji o stroju."
    owner_preview = ""
    if owner_preview_entries:
        rows_html = "".join(
            f"<tr><td>{html.escape(rank_label)}</td><td>{html.escape(outfit_label)}</td><td>{image_flag}</td></tr>"
            for rank_label, outfit_label, image_flag in owner_preview_entries
        )
        owner_preview = f"""
        <div class="form-box table-box scroll-card">
            <h3>Podglad konfiguracji rang</h3>
            <table>
                <thead><tr><th>Ranga</th><th>Nazwa stroju</th><th>Zdjecie</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
            <p class="muted" style="margin-top:14px">Pelna edycja strojow jest dostepna w ustawieniach ownera.</p>
        </div>
        """
    body = f"""
    <div class="welcome-card">
        <p class="eyebrow">Sekcja stroju</p>
        <div class="name-main" style="font-size:2.2rem">{html.escape(rank_name)}</div>
        <div class="pill">{html.escape(outfit_name)}</div>
        <p class="hero-sub">Tutaj widzisz stroj przypisany do rangi, na ktorej aktualnie jestes. Owner ustawia go osobno dla kazdej rangi.</p>
    </div>
    <div class="form-box">
        <h2>Twoj stroj sluzbowy</h2>
        <div class="stack">
            {image_markup}
            <div class="detail-box">
                <strong>Szczegoly</strong>
                <div style="white-space:normal;line-height:1.7">{details_markup}</div>
            </div>
        </div>
    </div>
    {owner_preview}
    """
    return shell("Stroje", body, user, "/stroje")


def trainings_page(user):
    conn = db()
    items = conn.execute("SELECT * FROM trainings ORDER BY id DESC").fetchall()
    users = conn.execute(
        """
        SELECT users.id, users.first_name, users.last_name, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type != 'owner'
        ORDER BY users.id ASC
        """
    ).fetchall()
    passes = {
        (row["user_id"], row["training_id"])
        for row in conn.execute("SELECT user_id, training_id FROM training_passes").fetchall()
    }
    allowed_instructor_ids = instructor_training_ids(conn, user["id"])
    instructor_rows = conn.execute(
        """
        SELECT training_instructors.training_id, users.first_name, users.last_name, ranks.name AS rank_name
        FROM training_instructors
        JOIN users ON users.id = training_instructors.user_id
        JOIN ranks ON ranks.id = users.rank_id
        ORDER BY users.first_name ASC, users.last_name ASC
        """
    ).fetchall()
    conn.close()
    instructors_by_training = {}
    for row in instructor_rows:
        instructors_by_training.setdefault(row["training_id"], []).append(
            f"{html.escape(row['first_name'])} {html.escape(row['last_name'])} - {html.escape(row['rank_name'])}"
        )
    rows = "".join(
        (
            f"<tr><td>{html.escape(row['name'])}</td>"
            f"<td>{('<a class=\"btn\" href=\"' + html.escape(row['drive_url']) + '\" target=\"_blank\">Otworz material</a>') if row['drive_url'] else '-'}</td>"
            f"<td>{'<br>'.join(instructors_by_training.get(row['id'], [])) or '-'}</td></tr>"
        )
        for row in items
    )
    add_form = ""
    if user["role_type"] == "owner":
        edit_rows = "".join(
            f"""
            <label>Szkolenie {index + 1}
                <input name="training_{row['id']}" value="{html.escape(row['name'])}" required>
                <input name="training_link_{row['id']}" value="{html.escape(row['drive_url'])}" placeholder="Link Google Drive">
            </label>
            """
            for index, row in enumerate(items)
        )
        user_options = "".join(
            f"<option value='{row['id']}'>{html.escape(row['first_name'])} {html.escape(row['last_name'])} - {html.escape(row['rank_name'])}</option>"
            for row in users
        )
        training_options = "".join(
            f"<option value='{row['id']}'>{html.escape(row['name'])}</option>"
            for row in items
        )
        training_checks = "".join(
            f"<label class='check-item'><input type='checkbox' name='training_id' value='{row['id']}'> <span>{html.escape(row['name'])}</span></label>"
            for row in items
        )
        instructor_rows_html = "".join(
            f"<tr><td>{html.escape(training_row['name'])}</td><td>{'<br>'.join(instructors_by_training.get(training_row['id'], [])) or '-'}</td></tr>"
            for training_row in items
        )
        pass_rows = "".join(
            f"<tr><td>{html.escape(user_row['first_name'])} {html.escape(user_row['last_name'])}</td><td>{html.escape(training_row['name'])}</td><td>{'✓' if (user_row['id'], training_row['id']) in passes else '-'}</td></tr>"
            for user_row in users
            for training_row in items
        )
        add_form = """
        <div class="form-box">
            <h2>Dodaj szkolenie</h2>
            <form method="post" action="/trainings/create" class="stack">
                <label>Nazwa szkolenia<input name="name" required></label>
                <label>Link Google Drive<input name="drive_url" placeholder="https://drive.google.com/..."></label>
                <button type="submit">Dodaj</button>
            </form>
        </div>
        """
        add_form += f"""
        <div class="form-box">
            <h2>Edytuj szkolenia i linki</h2>
            <form method="post" action="/trainings/update" class="stack">
                {edit_rows}
                <button type="submit">Zapisz nazwy szkolen</button>
            </form>
        </div>
        <div class="form-box">
            <h2>Nadaj albo odbierz szkolenie</h2>
            <form method="post" action="/trainings/assign" class="stack">
                <label>Pracownik<select name="user_id">{user_options}</select></label>
                <div class="stack">
                    <span>Szkolenia</span>
                    <div class="check-grid">
                        <label class='check-item'><input type='checkbox' name='training_id' value='ALL'> <span>ALL - wszystkie szkolenia</span></label>
                        {training_checks}
                    </div>
                </div>
                <label>Akcja
                    <select name="action_type">
                        <option value="grant">Nadaj szkolenie</option>
                        <option value="revoke">Odbierz szkolenie</option>
                    </select>
                </label>
                <button type="submit">Zapisz szkolenie</button>
            </form>
            <p class="muted">Mozesz zaznaczyc kilka szkolen naraz i dodac albo odebrac je jednej osobie jednym kliknieciem.</p>
        </div>
        <div class="form-box">
            <h2>Przypisz szkoleniowca</h2>
            <form method="post" action="/trainings/instructors" class="stack">
                <label>Szkoleniowiec<select name="user_id">{user_options}</select></label>
                <div class="stack">
                    <span>Szkolenia</span>
                    <div class="check-grid">
                        <label class='check-item'><input type='checkbox' name='training_id' value='ALL'> <span>ALL - wszystkie szkolenia</span></label>
                        {training_checks}
                    </div>
                </div>
                <label>Akcja
                    <select name="action_type">
                        <option value="assign">Przypisz do szkolenia</option>
                        <option value="remove">Usun ze szkolenia</option>
                    </select>
                </label>
                <button type="submit">Zapisz szkoleniowca</button>
            </form>
            <p class="muted">Mozesz zaznaczyc kilka szkolen naraz, na przyklad Evidence i Provocation dla tej samej osoby. Opcja ALL przypisze albo usunie szkoleniowca ze wszystkich szkolen jednoczesnie.</p>
        </div>
        <div class="form-box table-box scroll-card">
            <h2>Lista szkoleniowcow</h2>
            <table><thead><tr><th>Szkolenie</th><th>Szkoleniowcy</th></tr></thead><tbody>{instructor_rows_html or "<tr><td colspan='2'>Brak danych</td></tr>"}</tbody></table>
        </div>
        <div class="form-box table-box scroll-card">
            <h2>Stan szkolen ludzi</h2>
            <table><thead><tr><th>Pracownik</th><th>Szkolenie</th><th>Stan</th></tr></thead><tbody>{pass_rows or "<tr><td colspan='3'>Brak danych</td></tr>"}</tbody></table>
        </div>
        """
    elif allowed_instructor_ids:
        add_form = """
        <div class="form-box center">
            <h2>Masz uprawnienia szkoleniowca</h2>
            <p class="muted">Przejdz do zakladki Nadaj Szkolenie, aby zarzadzac tylko tymi szkoleniami, przy ktorych jestes szkoleniowcem.</p>
        </div>
        """
    body = f"""{add_form}<div class="form-box table-box scroll-card"><h2>Szkolenia</h2><table><thead><tr><th>Nazwa</th><th>Material</th><th>Szkoleniowcy</th></tr></thead><tbody>{rows}</tbody></table></div>"""
    return shell("Szkolenia", body, user, "/trainings")


def instructor_assign_page(user):
    conn = db()
    allowed_instructor_ids = instructor_training_ids(conn, user["id"])
    users = conn.execute(
        """
        SELECT users.id, users.first_name, users.last_name, users.login, ranks.name AS rank_name
        FROM users JOIN ranks ON ranks.id = users.rank_id
        WHERE users.is_active = 1
          AND users.role_type != 'owner'
        ORDER BY users.id ASC
        """
    ).fetchall()
    items = conn.execute("SELECT * FROM trainings ORDER BY id DESC").fetchall()
    passes = {
        (row["user_id"], row["training_id"])
        for row in conn.execute("SELECT user_id, training_id FROM training_passes").fetchall()
    }
    conn.close()
    if not allowed_instructor_ids:
        body = "<div class='form-box center'><h2>Nie masz przypisanych szkolen instruktorskich.</h2><p class='muted'>Owner musi najpierw ustawic Cie jako szkoleniowca.</p></div>"
        return shell("Nadaj Szkolenie", body, user, "/assign-training")
    user_options = "".join(
        f"<option value='{row['id']}'>{html.escape(row['first_name'])} {html.escape(row['last_name'])} - {html.escape(row['rank_name'])} ({html.escape(row['login'])})</option>"
        for row in users
        if row["id"] != user["id"]
    )
    training_options = "".join(
        f"<option value='{row['id']}'>{html.escape(row['name'])}</option>"
        for row in items
        if row["id"] in allowed_instructor_ids
    )
    training_checks = "".join(
        f"<label class='check-item'><input type='checkbox' name='training_id' value='{row['id']}'> <span>{html.escape(row['name'])}</span></label>"
        for row in items
        if row["id"] in allowed_instructor_ids
    )
    instructor_pass_rows = "".join(
        f"<tr><td>{html.escape(user_row['first_name'])} {html.escape(user_row['last_name'])}</td><td>{html.escape(training_row['name'])}</td><td>{'✓' if (user_row['id'], training_row['id']) in passes else '-'}</td></tr>"
        for user_row in users
        if user_row["id"] != user["id"]
        for training_row in items
        if training_row["id"] in allowed_instructor_ids
    )
    body = f"""
    <div class="form-box">
        <h2>Nadaj szkolenie</h2>
        <form method="post" action="/trainings/assign" class="stack">
            <label>Pracownik<select name="user_id">{user_options}</select></label>
            <div class="stack">
                <span>Szkolenia</span>
                <div class="check-grid">
                    <label class='check-item'><input type='checkbox' name='training_id' value='ALL'> <span>ALL - wszystkie Twoje szkolenia</span></label>
                    {training_checks}
                </div>
            </div>
            <label>Akcja
                <select name="action_type">
                    <option value="grant">Nadaj szkolenie</option>
                    <option value="revoke">Odbierz szkolenie</option>
                </select>
            </label>
            <button type="submit">Zapisz szkolenie</button>
        </form>
        <p class="muted">Mozesz zaznaczyc kilka szkolen naraz, ale tylko z tych, przy ktorych jestes szkoleniowcem. Jedna osoba moze byc szkoleniowcem wszystkiego.</p>
    </div>
        <div class="form-box table-box scroll-card">
        <h2>Stan Twoich szkolen</h2>
        <table><thead><tr><th>Pracownik</th><th>Szkolenie</th><th>Stan</th></tr></thead><tbody>{instructor_pass_rows or "<tr><td colspan='3'>Brak danych</td></tr>"}</tbody></table>
    </div>
    """
    return shell("Nadaj Szkolenie", body, user, "/assign-training")


def can_open_trader_case(conn, user, case_row):
    if not user or not case_row:
        return False
    if user["role_type"] == "owner":
        return True
    if user["role_type"] == "prokurator":
        assigned_id = case_row["assigned_prosecutor_id"]
        return assigned_id is None or int(assigned_id or 0) == int(user["id"])
    if int(case_row["creator_user_id"]) == int(user["id"]):
        return True
    return user_can_view_all_trader_cases(conn, user)


def can_manage_trader_status(user, case_row):
    if not user or not case_row:
        return False
    if user["role_type"] == "owner":
        return True
    if int(case_row["creator_user_id"]) == int(user["id"]):
        return True
    return case_row["assigned_prosecutor_id"] and int(case_row["assigned_prosecutor_id"]) == int(user["id"])


def can_delete_trader_case(user, case_row):
    if not user or not case_row:
        return False
    if user["role_type"] == "owner":
        return True
    return int(case_row["creator_user_id"]) == int(user["id"])


def can_chat_in_trader_case(user, case_row):
    if not user or not case_row:
        return False
    return bool(
        user["role_type"] == "owner"
        or int(case_row["creator_user_id"]) == int(user["id"])
        or (case_row["assigned_prosecutor_id"] and int(case_row["assigned_prosecutor_id"]) == int(user["id"]))
    )


def trader_case_messages(conn, case_id):
    return conn.execute(
        """
        SELECT trader_case_messages.*,
               users.first_name,
               users.last_name,
               users.login
        FROM trader_case_messages
        JOIN users ON users.id = trader_case_messages.author_user_id
        WHERE trader_case_messages.case_id = ?
        ORDER BY trader_case_messages.id ASC
        """,
        (case_id,),
    ).fetchall()


def trader_chat_html(messages, current_user_id):
    if not messages:
        return "<div class='empty-state'>Brak wiadomosci w teczce.</div>"
    return "".join(
        f"""
        <div class="chat-msg{' mine' if int(message['author_user_id']) == int(current_user_id) else ''}">
            <div class="chat-head">
                <strong>{html.escape(message['first_name'])} {html.escape(message['last_name'])} ({html.escape(message['login'])})</strong>
                <span>{html.escape(message['created_at'])}</span>
            </div>
            <div class="chat-body">{html.escape(message['message_text'] or '')}</div>
            {trader_attachment_html(message['attachment_url'])}
        </div>
        """
        for message in messages
    )


def trader_chat_poll_script(case_id, last_message_id):
    return f"""
    <script>
    (function () {{
        if (window.__traderChatPollInit) return;
        window.__traderChatPollInit = true;
        var caseId = '{case_id}';
        var lastMessageId = {int(last_message_id)};
        var requestInFlight = false;

        function activeChatList() {{
            return document.querySelector('[data-trader-chat-list]');
        }}

        function isNearBottom(element) {{
            return !!element && (element.scrollTop + element.clientHeight >= element.scrollHeight - 24);
        }}

        async function pollMessages() {{
            var chatList = activeChatList();
            if (!chatList || requestInFlight || document.hidden) return;
            requestInFlight = true;
            var keepBottom = isNearBottom(chatList);
            var currentScroll = chatList.scrollTop;
            try {{
                var response = await fetch('/handlarze/messages?case_id=' + encodeURIComponent(caseId) + '&last_message_id=' + encodeURIComponent(String(lastMessageId)), {{
                    credentials: 'same-origin',
                    cache: 'no-store',
                    headers: {{ 'X-Requested-With': 'trader-chat-poll' }}
                }});
                if (response.status === 204) {{
                    return;
                }}
                if (!response.ok) {{
                    if (response.status === 401 || response.status === 403) {{
                        window.location.href = '/login';
                    }}
                    return;
                }}
                var nextLastMessageId = parseInt(response.headers.get('X-Last-Message-Id') || String(lastMessageId), 10);
                var html = await response.text();
                chatList.innerHTML = html;
                if (!Number.isNaN(nextLastMessageId) && nextLastMessageId > lastMessageId && window.playPanelSound) {{
                    window.playPanelSound('message_in');
                }}
                if (!Number.isNaN(nextLastMessageId)) {{
                    lastMessageId = nextLastMessageId;
                }}
                if (keepBottom) {{
                    chatList.scrollTop = chatList.scrollHeight;
                }} else {{
                    chatList.scrollTop = currentScroll;
                }}
            }} catch (error) {{
            }} finally {{
                requestInFlight = false;
            }}
        }}

        window.setInterval(pollMessages, 3000);
    }})();
    </script>
    """


def trader_chat_updates(user, environ):
    query = parse_qs(environ.get("QUERY_STRING", ""))
    case_id = (query.get("case_id") or [""])[0].strip()
    try:
        last_message_id = int((query.get("last_message_id") or ["0"])[0].strip() or "0")
    except ValueError:
        last_message_id = 0
    conn = db()
    case_row = conn.execute("SELECT * FROM trader_cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row or not can_chat_in_trader_case(user, case_row):
        conn.close()
        return response_html("Brak dostepu", "403 Forbidden")
    messages = trader_case_messages(conn, case_id)
    conn.close()
    newest_message_id = int(messages[-1]["id"]) if messages else 0
    if newest_message_id <= last_message_id:
        return "204 No Content", [("X-Last-Message-Id", str(newest_message_id))], [b""]
    return response_html(
        trader_chat_html(messages, user["id"]),
        headers=[("X-Last-Message-Id", str(newest_message_id))],
    )


def traders_page(user, environ, archive_mode=False):
    conn = db()
    show_all = user_can_view_all_trader_cases(conn, user)
    show_all_archive = user_can_view_all_trader_archive(conn, user)
    if archive_mode and user["role_type"] == "member" and not show_all_archive:
        conn.close()
        return shell("Brak dostepu", "<div class='card center'><h2>Owner nie nadal Ci dostepu do archiwum teczek.</h2></div>", user, "/")
    selected_case_id = (parse_qs(environ.get("QUERY_STRING", "")).get("id") or [""])[0].strip()
    status_info = trader_status_map()
    prosecutor_label = "Brak przypisanego prokuratora"
    cases_query = """
        SELECT trader_cases.*,
               creator.first_name AS creator_first_name,
               creator.last_name AS creator_last_name,
               creator.rank_id AS creator_rank_id,
               prosecutor.first_name AS prosecutor_first_name,
               prosecutor.last_name AS prosecutor_last_name
        FROM trader_cases
        JOIN users AS creator ON creator.id = trader_cases.creator_user_id
        LEFT JOIN users AS prosecutor ON prosecutor.id = trader_cases.assigned_prosecutor_id
    """
    params = []
    where_clauses = []
    if archive_mode:
        where_clauses.append("trader_cases.status_color IN ('blue', 'red', 'black')")
    else:
        where_clauses.append("trader_cases.status_color NOT IN ('blue', 'red', 'black')")
    if user["role_type"] == "prokurator":
        where_clauses.append("(trader_cases.assigned_prosecutor_id IS NULL OR trader_cases.assigned_prosecutor_id = ?)")
        params.append(user["id"])
    elif user["role_type"] == "member" and not (show_all_archive if archive_mode else show_all):
        where_clauses.append("trader_cases.creator_user_id = ?")
        params.append(user["id"])
    if where_clauses:
        cases_query += " WHERE " + " AND ".join(where_clauses)
    cases_query += " ORDER BY trader_cases.updated_at DESC, trader_cases.id DESC"
    cases = conn.execute(cases_query, params).fetchall()
    selected_case = None
    if selected_case_id:
        selected_case = conn.execute(
            """
            SELECT trader_cases.*,
                   creator.first_name AS creator_first_name,
                   creator.last_name AS creator_last_name,
                   creator.login AS creator_login,
                   prosecutor.first_name AS prosecutor_first_name,
                   prosecutor.last_name AS prosecutor_last_name,
                   prosecutor.login AS prosecutor_login
            FROM trader_cases
            JOIN users AS creator ON creator.id = trader_cases.creator_user_id
            LEFT JOIN users AS prosecutor ON prosecutor.id = trader_cases.assigned_prosecutor_id
            WHERE trader_cases.id = ?
            """,
            (selected_case_id,),
        ).fetchone()
        if selected_case and (is_trader_case_archived(selected_case["status_color"]) != archive_mode or not can_open_trader_case(conn, user, selected_case)):
            selected_case = None
    messages = []
    if selected_case:
        messages = trader_case_messages(conn, selected_case["id"])
    conn.close()
    case_cards = []
    for case_row in cases:
        label, color_value, emoji = trader_status_label(case_row["status_color"])
        assigned_name = (
            f"{html.escape(case_row['prosecutor_first_name'])} {html.escape(case_row['prosecutor_last_name'])}"
            if case_row["assigned_prosecutor_id"]
            else "Do przejecia"
        )
        case_cards.append(
            f"""
            <a class="case-card{' active' if selected_case and int(selected_case['id']) == int(case_row['id']) else ''}" href="/handlarze{'/archiwum' if archive_mode else ''}?id={case_row['id']}" data-sound="switch_case">
                <div class="case-topline">
                    <span class="case-status-dot" style="background:{color_value}"></span>
                    <strong>Teczka #{case_row['id']}</strong>
                    <span>{emoji}</span>
                </div>
                <div>{html.escape(case_row['suspect_name']) or 'Brak danych podejrzanego'}</div>
                <div class="case-meta">Detektyw: {html.escape(case_row['detective_name']) or '-'}</div>
                <div class="case-meta">Organizacja: {html.escape(case_row['organization']) or '-'}</div>
                <div class="case-meta">Status: {html.escape(label)}</div>
                <div class="case-meta">Prokurator: {assigned_name}</div>
                <div class="inline-actions">
                    <span class="case-badge">{emoji} {html.escape(label)}</span>
                    {f"<span class='case-badge'>Przejal: {assigned_name}</span>" if case_row['assigned_prosecutor_id'] else "<span class='case-badge'>Czeka na prokuratora</span>"}
                </div>
                <span class="btn">Otworz teczke</span>
            </a>
            """
        )
    create_form = ""
    if user["role_type"] != "prokurator":
        status_options = "".join(
            f"<option value='{key}'>{emoji} {html.escape(label)}</option>"
            for key, (label, _color, emoji) in status_info.items()
        )
        trader_upload_widget = witness_upload_widget(
            "evidence_photo_files",
            "trader-evidence-upload",
            TRADER_EVIDENCE_MAX_IMAGES,
            0,
        )
        create_form = f"""
        <details class="form-box create-case-toggle">
            <summary>Stworz teczke <span class="muted">Kliknij, aby rozwinac formularz</span></summary>
            <form method="post" action="/handlarze/create" class="stack" enctype="multipart/form-data">
                <label>Imie i nazwisko Detektywa prowadzacego<input name="detective_name" value="{html.escape(user['first_name'] + ' ' + user['last_name'])}" required></label>
                <label>Imie i nazwisko podejrzanego<input name="suspect_name" required></label>
                <label>Organizacja<input name="organization"></label>
                <label>UID podejrzanego<input name="suspect_uid" required></label>
                <label>Nr. telefonu podejrzanego<input name="suspect_phone"></label>
                <label>Dom<input name="house_info"></label>
                <label>Apartament<input name="apartment_info"></label>
                <label>Przedmioty w sprzedazy<textarea name="sale_items"></textarea></label>
                <label>Ilosc<input name="amount_text"></label>
                <label>Paragrafy<textarea name="legal_articles"></textarea></label>
                <label>Linq (YouTube, screeny, pliki)<textarea name="evidence_links" placeholder="Wklej linq po jednej linii"></textarea></label>
                <div class="stack">
                    <span>Zdjecia, maksymalnie {TRADER_EVIDENCE_MAX_IMAGES}</span>
                    {trader_upload_widget}
                </div>
                <label>Kolor teczki
                    <select name="status_color">{status_options}</select>
                </label>
                <button type="submit">Utworz teczke</button>
            </form>
        </details>
        """
    if selected_case:
        selected_label, selected_color, selected_emoji = trader_status_label(selected_case["status_color"])
        prosecutor_name = (
            f"{html.escape(selected_case['prosecutor_first_name'])} {html.escape(selected_case['prosecutor_last_name'])}"
            if selected_case["assigned_prosecutor_id"]
            else prosecutor_label
        )
        evidence_entries = trader_case_evidence_entries(selected_case)
        evidence_image_entries = [
            entry
            for entry in evidence_entries
            if trader_attachment_kind(entry)[0] == "image"
        ]
        evidence_link_entries = [
            entry
            for entry in evidence_entries
            if trader_attachment_kind(entry)[0] != "image"
        ]
        evidence_images_html = "".join(
            f"<div class='witness-gallery-item'>{trader_attachment_html(entry)}</div>"
            for entry in evidence_image_entries
        ) or "<div class='empty-state'>Brak zdjec w tej teczce.</div>"
        evidence_links_html = "".join(
            f"""
            <div class="detail-box">
                <strong>{html.escape(trader_attachment_name(entry))}</strong>
                <div class="inline-actions">
                    <a class="btn" href="{html.escape(trader_file_url(entry))}" target="_blank" rel="noopener noreferrer">Otworz linq</a>
                </div>
            </div>
            """
            for entry in evidence_link_entries
        ) or "<div class='empty-state'>Brak linq w tej teczce.</div>"
        status_editor = ""
        if can_manage_trader_status(user, selected_case):
            status_editor = f"""
            <div class="form-box">
                <h3>Zmien kolor teczki</h3>
                <form method="post" action="/handlarze/status" class="stack">
                    <input type="hidden" name="case_id" value="{selected_case['id']}">
                    <input type="hidden" name="return_to" value="{'/handlarze/archiwum' if archive_mode else '/handlarze'}">
                    <select name="status_color">
                        {"".join(f"<option value='{key}'{' selected' if key == selected_case['status_color'] else ''}>{emoji} {html.escape(label)}</option>" for key, (label, _color, emoji) in status_info.items())}
                    </select>
                    <button type="submit">Zapisz status</button>
                </form>
            </div>
            """
        delete_box = ""
        if can_delete_trader_case(user, selected_case):
            delete_box = f"""
            <div class="form-box">
                <h3>Usun teczke</h3>
                <form method="post" action="/handlarze/delete" class="stack">
                    <input type="hidden" name="case_id" value="{selected_case['id']}">
                    <input type="hidden" name="return_to" value="{'/handlarze/archiwum' if archive_mode else '/handlarze'}">
                    <button type="submit" class="danger">Usun teczke</button>
                </form>
                <p class="muted">Ta akcja usuwa cala teczke razem z wiadomosciami w srodku.</p>
            </div>
            """
        claim_box = ""
        if user["role_type"] == "prokurator" and not selected_case["assigned_prosecutor_id"]:
            claim_box = f"""
            <div class="form-box center">
                <h3>Czy chcesz zajac sie ta sprawa?</h3>
                <form method="post" action="/handlarze/claim" style="display:flex;gap:12px;justify-content:center;flex-wrap:wrap" data-sound-submit="claim_success">
                    <input type="hidden" name="case_id" value="{selected_case['id']}">
                    <button type="submit" name="decision" value="yes">Tak</button>
                    <button type="submit" name="decision" value="no" class="danger">Nie</button>
                </form>
            </div>
            """
        can_chat = can_chat_in_trader_case(user, selected_case)
        chat_html = trader_chat_html(messages, user["id"])
        chat_poll_markup = trader_chat_poll_script(selected_case["id"], messages[-1]["id"] if messages else 0) if can_chat else ""
        chat_form = ""
        if can_chat:
            chat_form = f"""
            <form method="post" action="/handlarze/message" class="stack" enctype="multipart/form-data">
                <input type="hidden" name="case_id" value="{selected_case['id']}">
                <label>Wiadomosc<textarea name="message_text" placeholder="Napisz jak na Discordzie"></textarea></label>
                <label>Dodaj zdjecie / plik z komputera<input name="attachment_file" type="file" accept="image/*,video/*,.pdf,.zip,.rar,.7z,.txt,.doc,.docx"></label>
                <button type="submit">Wyslij</button>
            </form>
            """
        detail_body = f"""
        <div class="case-stage">
            <section class="case-hero">
                <div class="case-hero-header">
                    <div class="case-hero-title">
                        <div class="case-topline">
                            <span class="case-status-dot" style="background:{selected_color}"></span>
                            <h2 style="margin:0">Teczka #{selected_case['id']} {selected_emoji}</h2>
                        </div>
                        <p class="muted">Pelny podglad sprawy ze zdjeciami, linq i czatem prowadzacego z prokuratorem.</p>
                        <div class="case-badge-row">
                            <span class="case-badge">{selected_emoji} {html.escape(selected_label)}</span>
                            <span class="case-badge">Prokurator: {prosecutor_name}</span>
                            <span class="case-badge">Utworzono: {html.escape(selected_case['created_at'])}</span>
                        </div>
                    </div>
                    <div class="case-actions">
                        <a class="btn" href="/handlarze{'/archiwum' if archive_mode else ''}">Powrot do listy</a>
                    </div>
                </div>
            </section>
            <div class="detail-stack">
                <div class="detail-grid">
                    <div class="detail-box"><strong>Detektyw prowadzacy</strong>{html.escape(selected_case['detective_name']) or '-'}</div>
                    <div class="detail-box"><strong>Podejrzany</strong>{html.escape(selected_case['suspect_name']) or '-'}</div>
                    <div class="detail-box"><strong>Organizacja</strong>{html.escape(selected_case['organization']) or '-'}</div>
                    <div class="detail-box"><strong>UID podejrzanego</strong>{html.escape(selected_case['suspect_uid']) or '-'}</div>
                    <div class="detail-box"><strong>Nr telefonu</strong>{html.escape(selected_case['suspect_phone']) or '-'}</div>
                    <div class="detail-box"><strong>Dom</strong>{html.escape(selected_case['house_info']) or '-'}</div>
                    <div class="detail-box"><strong>Apartament</strong>{html.escape(selected_case['apartment_info']) or '-'}</div>
                    <div class="detail-box"><strong>Ilosc</strong>{html.escape(selected_case['amount_text']) or '-'}</div>
                </div>
                <div class="detail-grid">
                    <div class="detail-box"><strong>Przedmioty w sprzedazy</strong><div style="white-space:pre-wrap">{html.escape(selected_case['sale_items']) or '-'}</div></div>
                    <div class="detail-box"><strong>Paragrafy</strong><div style="white-space:pre-wrap">{html.escape(selected_case['legal_articles']) or '-'}</div></div>
                </div>
                <div class="form-box">
                    <h3>Zdjecia</h3>
                    <p class="muted">Dodane zdjecia: {len(evidence_image_entries)}</p>
                    <div class="witness-gallery">{evidence_images_html}</div>
                </div>
                <div class="form-box">
                    <h3>Linq</h3>
                    <p class="muted">Wklejone linq: {len(evidence_link_entries)}</p>
                    <div class="detail-grid">{evidence_links_html}</div>
                </div>
                {claim_box}
                {status_editor}
                {delete_box}
                <div class="form-box" id="chat">
                    <h3>Rozmowa w teczce</h3>
                    <p class="muted">Czat jest pod sprawa, zeby wszystko bylo czytelne w jednym miejscu.</p>
                    <div class="chat-shell">
                        <div class="chat-list" data-trader-chat-list>{chat_html}</div>
                        {chat_form}
                    </div>
                    {chat_poll_markup}
                </div>
            </div>
        </div>
        """
    else:
        detail_body = """
        <div class="form-box">
            <div class="empty-state">Wybierz teczke z listy, aby otworzyc pelny widok sprawy i czat.</div>
        </div>
        """
    access_box = ""
    if user["role_type"] == "owner":
        access_box = "<p class='muted'>Owner widzi wszystkie teczki i ustawia, ktore rangi DTU maja wglad do wszystkich spraw.</p>"
    elif user["role_type"] == "member" and show_all and not archive_mode:
        access_box = "<p class='muted'>Masz dodatkowe uprawnienie do podgladu wszystkich teczek DTU.</p>"
    elif user["role_type"] == "member" and show_all_archive and archive_mode:
        access_box = "<p class='muted'>Masz dodatkowe uprawnienie do podgladu archiwum teczek handlarzy.</p>"
    legend = "".join(
        f"<div class='status-line'><span class='case-status-dot' style='background:{color}'></span><span>{emoji} {html.escape(label)}</span></div>"
        for _key, (label, color, emoji) in status_info.items()
    )
    body = f"""
    <div class="form-box">
        <div class="action-bar">
            <div>
                <h2>{"Archiwum teczek" if archive_mode else "Handlarze"}</h2>
                <p class="muted">{"Tutaj trafiaja teczki zakonczone, wstrzymane albo przedawnione. Owner ustawia, ktore rangi DTU moga przegladac archiwum." if archive_mode else "DTU tworza teczki i zmieniaja im kolor. Prokurator widzi wszystkie wolne sprawy, moze przyjac jedna dla siebie i rozmawiac w srodku teczki z osoba prowadzaca."}</p>
            </div>
        </div>
        {access_box}
        <div class="status-legend">{legend}</div>
    </div>
    {create_form if not archive_mode and not selected_case else ""}
    {detail_body if selected_case else f"""
    <div class="case-grid">
        <div class="form-box">
            <h3>{"Lista archiwum" if archive_mode else "Lista teczek"}</h3>
            <div class="case-list">{''.join(case_cards) or "<div class='empty-state'>Brak teczek w tej sekcji.</div>"}</div>
        </div>
    </div>
    {detail_body}
    """}
    {upload_widget_script() if user["role_type"] != "prokurator" and not archive_mode else ""}
    """
    return shell("Archiwum" if archive_mode else "Handlarze", body, user, "/handlarze/archiwum" if archive_mode else "/handlarze")


def create_trader_case(user, environ):
    content_type = (environ.get("CONTENT_TYPE") or "").lower()
    if "multipart/form-data" in content_type:
        form, files = parse_multipart_form(environ)
    else:
        form = parse_post(environ)
        files = {}
    status_color = form.get("status_color", "green").strip()
    if status_color not in trader_status_map():
        status_color = "green"
    evidence_lines = [
        line.strip()
        for line in form.get("evidence_links", "").splitlines()
        if line.strip()
    ]
    for file_item in limited_uploaded_file_entries(files, "evidence_photo_files", TRADER_EVIDENCE_MAX_IMAGES):
        image_url = save_trader_upload(file_item)
        if image_url:
            evidence_lines.append(image_url)
    evidence_links = "\n".join(dict.fromkeys(evidence_lines))
    conn = db()
    conn.execute(
        """
        INSERT INTO trader_cases(
            creator_user_id, status_color, detective_name, suspect_name, organization, suspect_uid,
            suspect_phone, house_info, apartment_info, sale_items, amount_text, legal_articles,
            evidence_links, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            status_color,
            form.get("detective_name", "").strip(),
            form.get("suspect_name", "").strip(),
            form.get("organization", "").strip(),
            form.get("suspect_uid", "").strip(),
            form.get("suspect_phone", "").strip(),
            form.get("house_info", "").strip(),
            form.get("apartment_info", "").strip(),
            form.get("sale_items", "").strip(),
            form.get("amount_text", "").strip(),
            form.get("legal_articles", "").strip(),
            evidence_links,
            now_text(),
            now_text(),
        ),
    )
    case_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    add_log(conn, user["login"], "create_trader_case", f"Utworzono teczke handlarza #{case_id}")
    conn.commit()
    conn.close()
    return redirect(f"/handlarze?id={case_id}")


def claim_trader_case(user, environ):
    form = parse_post(environ)
    case_id = form.get("case_id", "").strip()
    decision = form.get("decision", "no").strip()
    conn = db()
    case_row = conn.execute("SELECT * FROM trader_cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono teczki.</h2></div>", user, "/handlarze"))
    if decision == "yes" and case_row["assigned_prosecutor_id"] is None:
        conn.execute(
            "UPDATE trader_cases SET assigned_prosecutor_id = ?, updated_at = ? WHERE id = ?",
            (user["id"], now_text(), case_id),
        )
        add_log(conn, user["login"], "claim_trader_case", f"Prokurator przejal teczke #{case_id}")
    conn.commit()
    conn.close()
    if decision == "yes":
        return redirect(f"/handlarze?id={case_id}&sound=claim_success")
    return redirect("/handlarze")


def update_trader_case_status(user, environ):
    form = parse_post(environ)
    case_id = form.get("case_id", "").strip()
    return_to = form.get("return_to", "/handlarze").strip()
    if return_to not in {"/handlarze", "/handlarze/archiwum"}:
        return_to = "/handlarze"
    status_color = form.get("status_color", "green").strip()
    if status_color not in trader_status_map():
        status_color = "green"
    conn = db()
    case_row = conn.execute("SELECT * FROM trader_cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row or not can_manage_trader_status(user, case_row):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie mozesz zmienic koloru tej teczki.</h2></div>", user, "/handlarze"))
    conn.execute(
        "UPDATE trader_cases SET status_color = ?, updated_at = ? WHERE id = ?",
        (status_color, now_text(), case_id),
    )
    add_log(conn, user["login"], "trader_case_status", f"Zmieniono kolor teczki #{case_id} na {status_color}")
    conn.commit()
    conn.close()
    target_section = "/handlarze/archiwum" if is_trader_case_archived(status_color) else return_to
    return redirect(f"{target_section}?id={case_id}")


def add_trader_case_message(user, environ):
    content_type = (environ.get("CONTENT_TYPE") or "").lower()
    if "multipart/form-data" in content_type:
        form, files = parse_multipart_form(environ)
    else:
        form = parse_post(environ)
        files = {}
    case_id = form.get("case_id", "").strip()
    message_text = form.get("message_text", "").strip()
    attachment_url = save_trader_upload(files.get("attachment_file")) if files else ""
    if not message_text and not attachment_url:
        return redirect(f"/handlarze?id={case_id}")
    conn = db()
    case_row = conn.execute("SELECT * FROM trader_cases WHERE id = ?", (case_id,)).fetchone()
    can_chat = can_chat_in_trader_case(user, case_row)
    if not can_chat:
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie masz dostepu do rozmowy w tej teczce.</h2></div>", user, "/handlarze"))
    conn.execute(
        "INSERT INTO trader_case_messages(case_id, author_user_id, message_text, attachment_url, created_at) VALUES (?, ?, ?, ?, ?)",
        (case_id, user["id"], message_text, attachment_url, now_text()),
    )
    conn.execute("UPDATE trader_cases SET updated_at = ? WHERE id = ?", (now_text(), case_id))
    add_log(conn, user["login"], "trader_case_message", f"Dodano wiadomosc do teczki #{case_id}")
    conn.commit()
    conn.close()
    return redirect(f"/handlarze?id={case_id}#chat")


def delete_trader_case(user, environ):
    form = parse_post(environ)
    case_id = form.get("case_id", "").strip()
    return_to = form.get("return_to", "/handlarze").strip()
    if return_to not in {"/handlarze", "/handlarze/archiwum"}:
        return_to = "/handlarze"
    conn = db()
    case_row = conn.execute("SELECT * FROM trader_cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row or not can_delete_trader_case(user, case_row):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie mozesz usunac tej teczki.</h2></div>", user, return_to))
    conn.execute("DELETE FROM trader_case_messages WHERE case_id = ?", (case_id,))
    conn.execute("DELETE FROM trader_cases WHERE id = ?", (case_id,))
    add_log(conn, user["login"], "delete_trader_case", f"Usunieto teczke #{case_id}")
    conn.commit()
    conn.close()
    return redirect(return_to)


def can_edit_crown_witness_post(user, post_row):
    return bool(user and post_row and int(post_row["creator_user_id"]) == int(user["id"]))


def can_delete_crown_witness_post(user, post_row):
    return bool(user and post_row and user["role_type"] == "owner")


def witness_upload_widget(field_name, widget_id, max_files, existing_count=0):
    remaining = max(0, int(max_files) - int(existing_count))
    status_text = (
        f"Masz juz {existing_count}/{max_files} zdjec. Mozesz dodac jeszcze {remaining}."
        if existing_count
        else f"Możesz dodać maksymalnie {max_files} zdjęć."
    )
    zone_copy = (
        f"Upusc zdjecia tutaj lub kliknij, aby wybrac (max {remaining})"
        if remaining
        else f"Osiagnieto limit {max_files} zdjec"
    )
    return f"""
    <div class="upload-widget witness-uploader" data-upload-widget="{widget_id}" data-max-files="{max_files}" data-existing-count="{existing_count}">
        <input class="upload-input-hidden" data-upload-input type="file" name="{field_name}" accept="image/*" multiple>
        <div class="upload-zone{' disabled' if remaining == 0 else ''}" data-upload-zone tabindex="0" role="button" aria-label="Dodaj zdjecia">
            <div class="upload-copy">
                <div class="upload-icon">⇪</div>
                <strong>{zone_copy}</strong>
                <span>Dozwolone: PNG, JPG, JPEG, GIF, WebP, BMP, SVG, HEIC<br>Możesz też wkleić zdjęcie skrótem Ctrl+V</span>
            </div>
        </div>
        <div class="upload-meta">
            <span data-upload-status>{status_text}</span>
            <span data-upload-counter>Wybrane teraz: 0</span>
        </div>
        <div class="upload-list" data-upload-list></div>
    </div>
    """


def upload_widget_script():
    return """
    <script>
    (function () {
        function createTransfer() {
            try {
                return new DataTransfer();
            } catch (error) {
                return null;
            }
        }
        function formatSize(bytes) {
            if (!bytes) return '0 B';
            const units = ['B', 'KB', 'MB', 'GB'];
            let size = bytes;
            let unitIndex = 0;
            while (size >= 1024 && unitIndex < units.length - 1) {
                size /= 1024;
                unitIndex += 1;
            }
            return (size >= 10 || unitIndex === 0 ? Math.round(size) : size.toFixed(1)) + ' ' + units[unitIndex];
        }
        function isAcceptedImage(file) {
            if (!file) return false;
            if ((file.type || '').toLowerCase().startsWith('image/')) return true;
            const lowerName = (file.name || '').toLowerCase();
            return ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.svg', '.heic'].some((ext) => lowerName.endsWith(ext));
        }
        function initUploader(widget) {
            const input = widget.querySelector('[data-upload-input]');
            const zone = widget.querySelector('[data-upload-zone]');
            const list = widget.querySelector('[data-upload-list]');
            const status = widget.querySelector('[data-upload-status]');
            const counter = widget.querySelector('[data-upload-counter]');
            const form = widget.closest('form');
            const maxFiles = parseInt(widget.getAttribute('data-max-files') || '10', 10);
            const existingCount = parseInt(widget.getAttribute('data-existing-count') || '0', 10);
            const transfer = createTransfer();
            let filesState = [];

            function syncInput() {
                if (!input) return;
                if (transfer) {
                    transfer.items.clear();
                    filesState.forEach((file) => transfer.items.add(file));
                    input.files = transfer.files;
                }
            }
            function render() {
                const remaining = Math.max(0, maxFiles - existingCount - filesState.length);
                if (counter) {
                    counter.textContent = 'Wybrane teraz: ' + filesState.length;
                }
                if (status) {
                    if (remaining > 0) {
                        status.textContent = existingCount
                            ? ('Masz juz ' + existingCount + '/' + maxFiles + ' zdjec. Mozesz dodac jeszcze ' + remaining + '.')
                            : ('Mozesz dodac maksymalnie ' + maxFiles + ' zdjec.');
                    } else {
                        status.textContent = 'Osiagnieto limit ' + maxFiles + ' zdjec.';
                    }
                }
                if (zone) {
                    zone.classList.toggle('disabled', remaining === 0);
                    const strong = zone.querySelector('strong');
                    if (strong) {
                        strong.textContent = remaining > 0
                            ? ('Upusc zdjecia tutaj lub kliknij, aby wybrac (max ' + remaining + ')')
                            : ('Osiagnieto limit ' + maxFiles + ' zdjec');
                    }
                }
                if (list) {
                    list.innerHTML = filesState.map((file, index) => `
                        <div class="upload-item">
                            <div>
                                <div class="upload-item-name">${file.name}</div>
                                <div class="upload-item-size">${formatSize(file.size)}</div>
                            </div>
                            <button type="button" class="upload-remove" data-remove-index="${index}">Usun</button>
                        </div>
                    `).join('');
                }
                syncInput();
            }
            function addFiles(sourceFiles) {
                if (!sourceFiles || !sourceFiles.length) return;
                let remaining = Math.max(0, maxFiles - existingCount - filesState.length);
                if (remaining <= 0) {
                    render();
                    return;
                }
                Array.from(sourceFiles).forEach((file) => {
                    if (remaining <= 0) return;
                    if (!isAcceptedImage(file)) return;
                    const duplicate = filesState.some((item) => item.name === file.name && item.size === file.size && item.lastModified === file.lastModified);
                    if (duplicate) return;
                    filesState.push(file);
                    remaining -= 1;
                });
                render();
            }
            if (zone && input) {
                zone.addEventListener('click', () => {
                    if (!zone.classList.contains('disabled')) {
                        input.click();
                    }
                });
                zone.addEventListener('keydown', (event) => {
                    if ((event.key === 'Enter' || event.key === ' ') && !zone.classList.contains('disabled')) {
                        event.preventDefault();
                        input.click();
                    }
                });
                ['dragenter', 'dragover'].forEach((eventName) => {
                    zone.addEventListener(eventName, (event) => {
                        event.preventDefault();
                        if (!zone.classList.contains('disabled')) {
                            zone.classList.add('dragover');
                        }
                    });
                });
                ['dragleave', 'dragend', 'drop'].forEach((eventName) => {
                    zone.addEventListener(eventName, () => zone.classList.remove('dragover'));
                });
                zone.addEventListener('drop', (event) => {
                    event.preventDefault();
                    if (!zone.classList.contains('disabled')) {
                        addFiles(event.dataTransfer && event.dataTransfer.files ? event.dataTransfer.files : []);
                    }
                });
                input.addEventListener('change', () => {
                    addFiles(input.files);
                });
            }
            if (list) {
                list.addEventListener('click', (event) => {
                    const button = event.target.closest('[data-remove-index]');
                    if (!button) return;
                    const index = parseInt(button.getAttribute('data-remove-index') || '-1', 10);
                    if (index < 0) return;
                    filesState = filesState.filter((_, itemIndex) => itemIndex !== index);
                    render();
                });
            }
            if (form) {
                form.addEventListener('paste', (event) => {
                    const clipboardFiles = Array.from(event.clipboardData && event.clipboardData.files ? event.clipboardData.files : []);
                    if (!clipboardFiles.length) return;
                    addFiles(clipboardFiles);
                });
            }
            render();
        }
        document.querySelectorAll('.witness-uploader').forEach(initUploader);
    })();
    </script>
    """


def crown_witness_page(user, environ):
    if not user_can_view_crown_witnesses(user):
        return shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest dostepna tylko dla DTU.</h2></div>", user, "/")
    conn = db()
    query = parse_qs(environ.get("QUERY_STRING", ""))
    edit_post_id = (query.get("edit") or [""])[0].strip()
    selected_post_id = (query.get("id") or query.get("edit") or [""])[0].strip()
    rows = conn.execute(
        """
        SELECT crown_witness_posts.*,
               users.first_name,
               users.last_name,
               users.login
        FROM crown_witness_posts
        JOIN users ON users.id = crown_witness_posts.creator_user_id
        ORDER BY crown_witness_posts.updated_at DESC, crown_witness_posts.id DESC
        """
    ).fetchall()
    images = conn.execute(
        "SELECT * FROM crown_witness_images ORDER BY id ASC"
    ).fetchall()
    conn.close()
    images_by_post = {}
    for row in images:
        images_by_post.setdefault(row["post_id"], []).append(row["image_url"])
    status_options = "".join(
        f"<option value='{key}'>{emoji} {html.escape(label)}</option>"
        for key, (label, _color, emoji) in crown_witness_status_map().items()
    )
    create_upload_widget = witness_upload_widget("photo_files", "witness-create-upload", WITNESS_MAX_IMAGES, 0)
    create_form = f"""
    <details class="form-box create-case-toggle">
        <summary>Dodaj swiadka koronnego <span class="muted">Kliknij, aby rozwinac formularz</span></summary>
        <form method="post" action="/swiadkowie-koronni/create" class="stack" enctype="multipart/form-data">
            <label>Imie i nazwisko Detektywa prowadzacego<input name="detective_name" value="{html.escape(user['first_name'] + ' ' + user['last_name'])}" required></label>
            <label>UID detektywa<input name="detective_uid" required></label>
            <label>Imie i nazwisko Swiadka<input name="witness_name" required></label>
            <label>UID swiadka<input name="witness_uid" required></label>
            <label>Do jakiej organizacji nalezy<input name="organization"></label>
            <label>Numer telefonu<input name="phone_number"></label>
            <div class="stack">
                <span>Zdjecia z komputera, maksymalnie {WITNESS_MAX_IMAGES}</span>
                {create_upload_widget}
            </div>
            <label>Kolor statusu<select name="status_color">{status_options}</select></label>
            <button type="submit">Dodaj wpis</button>
        </form>
    </details>
    """
    if not user_can_create_crown_witnesses(user):
        create_form = ""
    cards = []
    selected_post = None
    for post in rows:
        status_label, status_color_value, status_emoji = crown_witness_status_label(post["status_color"])
        image_count = len(images_by_post.get(post["id"], []))
        if selected_post_id and selected_post_id == str(post["id"]):
            selected_post = post
        cards.append(
            f"""
            <a class="case-card{' active' if selected_post_id == str(post['id']) else ''}" href="/swiadkowie-koronni?id={post['id']}">
                <div class="case-topline">
                    <span class="case-status-dot" style="background:{status_color_value}"></span>
                    <strong>{status_emoji} {html.escape(post['witness_name'])}</strong>
                </div>
                <div class="case-meta">Detektyw: {html.escape(post['detective_name']) or '-'}</div>
                <div class="case-meta">Autor: {html.escape(post['first_name'])} {html.escape(post['last_name'])}</div>
                <div class="case-meta">Zdjecia: {image_count}/{WITNESS_MAX_IMAGES}</div>
                <div class="inline-actions">
                    <span class="case-badge">{html.escape(status_label)}</span>
                </div>
                <span class="btn">Otworz</span>
            </a>
            """
        )
    detail_html = "<div class='form-box'><div class='empty-state'>Wybierz swiadka z listy i kliknij Otworz, aby zobaczyc pelny wpis.</div></div>"
    if selected_post:
        status_label, _status_color_value, status_emoji = crown_witness_status_label(selected_post["status_color"])
        image_count = len(images_by_post.get(selected_post["id"], []))
        gallery_html = "".join(
            f"<div class='witness-gallery-item'>{trader_attachment_html(image_url)}</div>"
            for image_url in images_by_post.get(selected_post["id"], [])
        ) or "<div class='empty-state'>Brak dodanych zdjec.</div>"
        edit_html = ""
        if can_edit_crown_witness_post(user, selected_post):
            edit_button = f"<a class='btn' href='/swiadkowie-koronni?id={selected_post['id']}&edit={selected_post['id']}'>Edytuj wpis</a>"
            if edit_post_id == str(selected_post["id"]):
                edit_upload_widget = witness_upload_widget("photo_files", f"witness-edit-upload-{selected_post['id']}", WITNESS_MAX_IMAGES, image_count)
                edit_html = f"""
                <div class="witness-edit-shell">
                    <form method="post" action="/swiadkowie-koronni/update" class="stack" enctype="multipart/form-data">
                        <input type="hidden" name="post_id" value="{selected_post['id']}">
                        <label>Imie i nazwisko Detektywa prowadzacego<input name="detective_name" value="{html.escape(selected_post['detective_name'])}" required></label>
                        <label>UID detektywa<input name="detective_uid" value="{html.escape(selected_post['detective_uid'])}" required></label>
                        <label>Imie i nazwisko Swiadka<input name="witness_name" value="{html.escape(selected_post['witness_name'])}" required></label>
                        <label>UID swiadka<input name="witness_uid" value="{html.escape(selected_post['witness_uid'])}" required></label>
                        <label>Do jakiej organizacji nalezy<input name="organization" value="{html.escape(selected_post['organization'])}"></label>
                        <label>Numer telefonu<input name="phone_number" value="{html.escape(selected_post['phone_number'])}"></label>
                        <div class="stack">
                            <span>Dodaj kolejne zdjecia, lacznie maksymalnie {WITNESS_MAX_IMAGES} (obecnie: {image_count})</span>
                            {edit_upload_widget}
                        </div>
                        <label>Kolor statusu
                            <select name="status_color">
                                {"".join(f"<option value='{key}'{' selected' if key == selected_post['status_color'] else ''}>{emoji} {html.escape(label)}</option>" for key, (label, _color, emoji) in crown_witness_status_map().items())}
                            </select>
                        </label>
                        <div class="inline-actions">
                            <button type="submit">Zapisz zmiany</button>
                            <a class="btn" href="/swiadkowie-koronni?id={selected_post['id']}">Anuluj</a>
                        </div>
                    </form>
                </div>
                """
            else:
                edit_html = f"<div class='inline-actions'>{edit_button}</div>"
        delete_html = ""
        if can_delete_crown_witness_post(user, selected_post):
            delete_html = f"""
            <form method="post" action="/swiadkowie-koronni/delete" class="inline-actions">
                <input type="hidden" name="post_id" value="{selected_post['id']}">
                <button type="submit" class="danger">Usun wpis</button>
            </form>
            """
        detail_html = f"""
        <article class="witness-card">
            <div class="witness-header">
                <div class="witness-title">
                    <h3>{status_emoji} {html.escape(selected_post['witness_name'])}</h3>
                    <div class="case-badge-row">
                        <span class="case-badge">{status_emoji} {html.escape(status_label)}</span>
                        <span class="case-badge">Detektyw: {html.escape(selected_post['detective_name'])}</span>
                        <span class="case-badge">Autor: {html.escape(selected_post['first_name'])} {html.escape(selected_post['last_name'])}</span>
                        <span class="case-badge">Zdjecia: {image_count}/{WITNESS_MAX_IMAGES}</span>
                    </div>
                </div>
                <div class="witness-meta">
                    <span>{html.escape(selected_post['created_at'])}</span>
                    <span>Login: {html.escape(selected_post['login'])}</span>
                </div>
            </div>
            <div class="detail-grid">
                <div class="detail-box"><strong>UID detektywa</strong>{html.escape(selected_post['detective_uid'])}</div>
                <div class="detail-box"><strong>UID swiadka</strong>{html.escape(selected_post['witness_uid'])}</div>
                <div class="detail-box"><strong>Organizacja</strong>{html.escape(selected_post['organization']) or '-'}</div>
                <div class="detail-box"><strong>Numer telefonu</strong>{html.escape(selected_post['phone_number']) or '-'}</div>
            </div>
            <div>
                <strong style="display:block;margin-bottom:10px">Zdjecia</strong>
                <div class="witness-gallery">{gallery_html}</div>
            </div>
            {edit_html}
            {delete_html}
        </article>
        """
    body = f"""
    <div class="form-box">
        <div class="action-bar">
            <div>
                <h2>Swiadkowie Koronni</h2>
                <p class="muted">Kazde DTU widzi wszystkie wpisy, moze dodawac swoje posty i edytowac tylko swoje wraz ze zmiana koloru statusu. Owner ma dodatkowo podglad i moze usuwac wpisy swiadkow koronnych.</p>
            </div>
        </div>
        <div class="status-legend">
            {"".join(f"<div class='status-line'><span class='case-status-dot' style='background:{color}'></span><span>{emoji} {html.escape(label)}</span></div>" for _key, (label, color, emoji) in crown_witness_status_map().items())}
        </div>
    </div>
    {create_form}
    <div class="form-box">
        <h3>Lista swiadkow</h3>
        <div class="case-list">{''.join(cards) or "<div class='empty-state'>Brak wpisow swiadkow koronnych.</div>"}</div>
    </div>
    {detail_html}
    <script>
    (function () {{
        function createTransfer() {{
            try {{
                return new DataTransfer();
            }} catch (error) {{
                return null;
            }}
        }}
        function formatSize(bytes) {{
            if (!bytes) return '0 B';
            const units = ['B', 'KB', 'MB', 'GB'];
            let size = bytes;
            let unitIndex = 0;
            while (size >= 1024 && unitIndex < units.length - 1) {{
                size /= 1024;
                unitIndex += 1;
            }}
            return (size >= 10 || unitIndex === 0 ? Math.round(size) : size.toFixed(1)) + ' ' + units[unitIndex];
        }}
        function isAcceptedImage(file) {{
            if (!file) return false;
            if ((file.type || '').toLowerCase().startsWith('image/')) return true;
            const lowerName = (file.name || '').toLowerCase();
            return ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.svg', '.heic'].some((ext) => lowerName.endsWith(ext));
        }}
        function initUploader(widget) {{
            const input = widget.querySelector('[data-upload-input]');
            const zone = widget.querySelector('[data-upload-zone]');
            const list = widget.querySelector('[data-upload-list]');
            const status = widget.querySelector('[data-upload-status]');
            const counter = widget.querySelector('[data-upload-counter]');
            const form = widget.closest('form');
            const maxFiles = parseInt(widget.getAttribute('data-max-files') || '10', 10);
            const existingCount = parseInt(widget.getAttribute('data-existing-count') || '0', 10);
            const transfer = createTransfer();
            let filesState = [];

            function syncInput() {{
                if (!input) return;
                if (transfer) {{
                    transfer.items.clear();
                    filesState.forEach((file) => transfer.items.add(file));
                    input.files = transfer.files;
                }}
            }}
            function render() {{
                const remaining = Math.max(0, maxFiles - existingCount - filesState.length);
                if (counter) {{
                    counter.textContent = 'Wybrane teraz: ' + filesState.length;
                }}
                if (status) {{
                    if (remaining > 0) {{
                        status.textContent = existingCount
                            ? ('Masz juz ' + existingCount + '/' + maxFiles + ' zdjec. Mozesz dodac jeszcze ' + remaining + '.')
                            : ('Możesz dodać maksymalnie ' + maxFiles + ' zdjęć.');
                    }} else {{
                        status.textContent = 'Osiagnieto limit ' + maxFiles + ' zdjec.';
                    }}
                }}
                if (zone) {{
                    zone.classList.toggle('disabled', remaining === 0);
                    const strong = zone.querySelector('strong');
                    if (strong) {{
                        strong.textContent = remaining > 0
                            ? ('Upusc zdjecia tutaj lub kliknij, aby wybrac (max ' + remaining + ')')
                            : ('Osiagnieto limit ' + maxFiles + ' zdjec');
                    }}
                }}
                if (list) {{
                    list.innerHTML = filesState.map((file, index) => `
                        <div class="upload-item">
                            <div>
                                <div class="upload-item-name">${{file.name}}</div>
                                <div class="upload-item-size">${{formatSize(file.size)}}</div>
                            </div>
                            <button type="button" class="upload-remove" data-remove-index="${{index}}">Usun</button>
                        </div>
                    `).join('');
                }}
                syncInput();
            }}
            function addFiles(sourceFiles) {{
                if (!sourceFiles || !sourceFiles.length) return;
                let remaining = Math.max(0, maxFiles - existingCount - filesState.length);
                if (remaining <= 0) {{
                    render();
                    return;
                }}
                Array.from(sourceFiles).forEach((file) => {{
                    if (remaining <= 0) return;
                    if (!isAcceptedImage(file)) return;
                    const duplicate = filesState.some((item) => item.name === file.name && item.size === file.size && item.lastModified === file.lastModified);
                    if (duplicate) return;
                    filesState.push(file);
                    remaining -= 1;
                }});
                render();
            }}
            if (zone && input) {{
                zone.addEventListener('click', () => {{
                    if (!zone.classList.contains('disabled')) {{
                        input.click();
                    }}
                }});
                zone.addEventListener('keydown', (event) => {{
                    if ((event.key === 'Enter' || event.key === ' ') && !zone.classList.contains('disabled')) {{
                        event.preventDefault();
                        input.click();
                    }}
                }});
                ['dragenter', 'dragover'].forEach((eventName) => {{
                    zone.addEventListener(eventName, (event) => {{
                        event.preventDefault();
                        if (!zone.classList.contains('disabled')) {{
                            zone.classList.add('dragover');
                        }}
                    }});
                }});
                ['dragleave', 'dragend', 'drop'].forEach((eventName) => {{
                    zone.addEventListener(eventName, () => zone.classList.remove('dragover'));
                }});
                zone.addEventListener('drop', (event) => {{
                    event.preventDefault();
                    if (!zone.classList.contains('disabled')) {{
                        addFiles(event.dataTransfer && event.dataTransfer.files ? event.dataTransfer.files : []);
                    }}
                }});
                input.addEventListener('change', () => {{
                    addFiles(input.files);
                }});
            }}
            if (list) {{
                list.addEventListener('click', (event) => {{
                    const button = event.target.closest('[data-remove-index]');
                    if (!button) return;
                    const index = parseInt(button.getAttribute('data-remove-index') || '-1', 10);
                    if (index < 0) return;
                    filesState = filesState.filter((_, itemIndex) => itemIndex !== index);
                    render();
                }});
            }}
            if (form) {{
                form.addEventListener('paste', (event) => {{
                    const clipboardFiles = Array.from(event.clipboardData && event.clipboardData.files ? event.clipboardData.files : []);
                    if (!clipboardFiles.length) return;
                    addFiles(clipboardFiles);
                }});
            }}
            render();
        }}
        document.querySelectorAll('.witness-uploader').forEach(initUploader);
    }})();
    </script>
    """
    return shell("Swiadkowie Koronni", body, user, "/swiadkowie-koronni")


def create_crown_witness_post(user, environ):
    form, files = parse_multipart_form(environ)
    status_color = form.get("status_color", "green").strip()
    if status_color not in crown_witness_status_map():
        status_color = "green"
    photo_files = limited_uploaded_file_entries(files, "photo_files", WITNESS_MAX_IMAGES)
    conn = db()
    conn.execute(
        """
        INSERT INTO crown_witness_posts(
            creator_user_id, status_color, detective_name, detective_uid, witness_name, witness_uid,
            organization, phone_number, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            status_color,
            form.get("detective_name", "").strip(),
            form.get("detective_uid", "").strip(),
            form.get("witness_name", "").strip(),
            form.get("witness_uid", "").strip(),
            form.get("organization", "").strip(),
            form.get("phone_number", "").strip(),
            now_text(),
            now_text(),
        ),
    )
    post_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    for file_item in photo_files:
        image_url = save_uploaded_file(file_item, WITNESS_UPLOADS_DIR, "/static/uploads/swiadkowie")
        if image_url:
            conn.execute(
                "INSERT INTO crown_witness_images(post_id, image_url, created_at) VALUES (?, ?, ?)",
                (post_id, image_url, now_text()),
            )
    add_log(conn, user["login"], "create_crown_witness_post", f"Dodano swiadka koronnego #{post_id}")
    conn.commit()
    conn.close()
    return redirect("/swiadkowie-koronni")


def update_crown_witness_post(user, environ):
    form, files = parse_multipart_form(environ)
    post_id = form.get("post_id", "").strip()
    status_color = form.get("status_color", "green").strip()
    if status_color not in crown_witness_status_map():
        status_color = "green"
    conn = db()
    post = conn.execute("SELECT * FROM crown_witness_posts WHERE id = ?", (post_id,)).fetchone()
    if not post or not can_edit_crown_witness_post(user, post):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Mozesz edytowac tylko swoj wpis swiadka koronnego.</h2></div>", user, "/swiadkowie-koronni"))
    current_image_count = conn.execute("SELECT COUNT(*) FROM crown_witness_images WHERE post_id = ?", (post_id,)).fetchone()[0]
    remaining_slots = max(0, WITNESS_MAX_IMAGES - int(current_image_count))
    photo_files = limited_uploaded_file_entries(files, "photo_files", remaining_slots)
    conn.execute(
        """
        UPDATE crown_witness_posts
        SET status_color = ?, detective_name = ?, detective_uid = ?, witness_name = ?, witness_uid = ?,
            organization = ?, phone_number = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            status_color,
            form.get("detective_name", "").strip(),
            form.get("detective_uid", "").strip(),
            form.get("witness_name", "").strip(),
            form.get("witness_uid", "").strip(),
            form.get("organization", "").strip(),
            form.get("phone_number", "").strip(),
            now_text(),
            post_id,
        ),
    )
    for file_item in photo_files:
        image_url = save_uploaded_file(file_item, WITNESS_UPLOADS_DIR, "/static/uploads/swiadkowie")
        if image_url:
            conn.execute(
                "INSERT INTO crown_witness_images(post_id, image_url, created_at) VALUES (?, ?, ?)",
                (post_id, image_url, now_text()),
            )
    add_log(conn, user["login"], "update_crown_witness_post", f"Zmieniono wpis swiadka koronnego #{post_id}")
    conn.commit()
    conn.close()
    return redirect("/swiadkowie-koronni")


def delete_crown_witness_post(user, environ):
    form = parse_post(environ)
    post_id = form.get("post_id", "").strip()
    conn = db()
    post = conn.execute("SELECT * FROM crown_witness_posts WHERE id = ?", (post_id,)).fetchone()
    if not post or not can_delete_crown_witness_post(user, post):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Tylko owner moze usuwac wpisy swiadkow koronnych.</h2></div>", user, "/swiadkowie-koronni"))
    image_rows = conn.execute("SELECT image_url FROM crown_witness_images WHERE post_id = ?", (post_id,)).fetchall()
    for image_row in image_rows:
        delete_public_upload(image_row["image_url"])
    conn.execute("DELETE FROM crown_witness_images WHERE post_id = ?", (post_id,))
    conn.execute("DELETE FROM crown_witness_posts WHERE id = ?", (post_id,))
    add_log(conn, user["login"], "delete_crown_witness_post", f"Usunieto wpis swiadka koronnego #{post_id}")
    conn.commit()
    conn.close()
    return redirect("/swiadkowie-koronni")


def can_edit_vehicle_raid_post(user, post_row):
    return bool(user and post_row and int(post_row["creator_user_id"]) == int(user["id"]))


def can_delete_vehicle_raid_post(user, post_row):
    return bool(user and post_row and user["role_type"] == "owner")


def vehicle_raids_page(user, environ):
    if not user_can_view_vehicle_raids(user):
        return shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest dostepna tylko dla DTU.</h2></div>", user, "/")
    conn = db()
    query = parse_qs(environ.get("QUERY_STRING", ""))
    edit_post_id = (query.get("edit") or [""])[0].strip()
    selected_post_id = (query.get("id") or query.get("edit") or [""])[0].strip()
    rows = conn.execute(
        """
        SELECT vehicle_raid_posts.*,
               users.first_name,
               users.last_name,
               users.login
        FROM vehicle_raid_posts
        JOIN users ON users.id = vehicle_raid_posts.creator_user_id
        ORDER BY vehicle_raid_posts.updated_at DESC, vehicle_raid_posts.id DESC
        """
    ).fetchall()
    images = conn.execute("SELECT * FROM vehicle_raid_images ORDER BY id ASC").fetchall()
    conn.close()
    images_by_post = {}
    for row in images:
        images_by_post.setdefault(row["post_id"], []).append(row["image_url"])
    create_upload_widget = witness_upload_widget("photo_files", "vehicle-raid-create-upload", VEHICLE_RAID_MAX_IMAGES, 0)
    create_form = f"""
    <details class="form-box create-case-toggle">
        <summary>Dodaj formularz <span class="muted">Kliknij, aby rozwinac formularz</span></summary>
        <form method="post" action="/auta-napady/create" class="stack" enctype="multipart/form-data">
            <label>Imie i nazwisko Detektywa prowadzacego<input name="detective_name" value="{html.escape(user['first_name'] + ' ' + user['last_name'])}" required></label>
            <label>Marka pojazdu<input name="vehicle_brand" required></label>
            <label>Imie i nazwisko wlasciciela<input name="owner_name" required></label>
            <label>Opis sytuacji<textarea name="situation_description" required></textarea></label>
            <label>Dowody (ss pojazdu z kazdej strony, widoczna rejestracja, informacje VIN)<textarea name="evidence_info" required></textarea></label>
            <div class="stack">
                <span>Zdjecia z komputera, maksymalnie {VEHICLE_RAID_MAX_IMAGES}</span>
                {create_upload_widget}
            </div>
            <button type="submit">Dodaj wpis</button>
        </form>
    </details>
    """
    if not user_can_create_vehicle_raids(user):
        create_form = ""
    cards = []
    selected_post = None
    for post in rows:
        image_count = len(images_by_post.get(post["id"], []))
        if selected_post_id and selected_post_id == str(post["id"]):
            selected_post = post
        cards.append(
            f"""
            <a class="case-card{' active' if selected_post_id == str(post['id']) else ''}" href="/auta-napady?id={post['id']}">
                <div class="case-topline">
                    <span class="case-status-dot" style="background:#4f8cff"></span>
                    <strong>{html.escape(post['vehicle_brand'])}</strong>
                </div>
                <div class="case-meta">Detektyw: {html.escape(post['detective_name']) or '-'}</div>
                <div class="case-meta">Wlasciciel: {html.escape(post['owner_name']) or '-'}</div>
                <div class="case-meta">Autor: {html.escape(post['first_name'])} {html.escape(post['last_name'])}</div>
                <div class="case-meta">Zdjecia: {image_count}/{VEHICLE_RAID_MAX_IMAGES}</div>
                <span class="btn">Otworz</span>
            </a>
            """
        )
    detail_html = "<div class='form-box'><div class='empty-state'>Wybierz wpis z listy i kliknij Otworz, aby zobaczyc szczegoly.</div></div>"
    if selected_post:
        image_count = len(images_by_post.get(selected_post["id"], []))
        gallery_html = "".join(
            f"<div class='witness-gallery-item'>{trader_attachment_html(image_url)}</div>"
            for image_url in images_by_post.get(selected_post["id"], [])
        ) or "<div class='empty-state'>Brak dodanych zdjec.</div>"
        edit_html = ""
        if can_edit_vehicle_raid_post(user, selected_post):
            edit_button = f"<a class='btn' href='/auta-napady?id={selected_post['id']}&edit={selected_post['id']}'>Edytuj wpis</a>"
            if edit_post_id == str(selected_post["id"]):
                edit_upload_widget = witness_upload_widget("photo_files", f"vehicle-raid-edit-upload-{selected_post['id']}", VEHICLE_RAID_MAX_IMAGES, image_count)
                edit_html = f"""
                <div class="witness-edit-shell">
                    <form method="post" action="/auta-napady/update" class="stack" enctype="multipart/form-data">
                        <input type="hidden" name="post_id" value="{selected_post['id']}">
                        <label>Imie i nazwisko Detektywa prowadzacego<input name="detective_name" value="{html.escape(selected_post['detective_name'])}" required></label>
                        <label>Marka pojazdu<input name="vehicle_brand" value="{html.escape(selected_post['vehicle_brand'])}" required></label>
                        <label>Imie i nazwisko wlasciciela<input name="owner_name" value="{html.escape(selected_post['owner_name'])}" required></label>
                        <label>Opis sytuacji<textarea name="situation_description" required>{html.escape(selected_post['situation_description'])}</textarea></label>
                        <label>Dowody (ss pojazdu z kazdej strony, widoczna rejestracja, informacje VIN)<textarea name="evidence_info" required>{html.escape(selected_post['evidence_info'])}</textarea></label>
                        <div class="stack">
                            <span>Dodaj kolejne zdjecia, lacznie maksymalnie {VEHICLE_RAID_MAX_IMAGES} (obecnie: {image_count})</span>
                            {edit_upload_widget}
                        </div>
                        <div class="inline-actions">
                            <button type="submit">Zapisz zmiany</button>
                            <a class="btn" href="/auta-napady?id={selected_post['id']}">Anuluj</a>
                        </div>
                    </form>
                </div>
                """
            else:
                edit_html = f"<div class='inline-actions'>{edit_button}</div>"
        delete_html = ""
        if can_delete_vehicle_raid_post(user, selected_post):
            delete_html = f"""
            <form method="post" action="/auta-napady/delete" class="inline-actions">
                <input type="hidden" name="post_id" value="{selected_post['id']}">
                <button type="submit" class="danger">Usun wpis</button>
            </form>
            """
        detail_html = f"""
        <article class="witness-card">
            <div class="witness-header">
                <div class="witness-title">
                    <h3>{html.escape(selected_post['vehicle_brand'])}</h3>
                    <div class="case-badge-row">
                        <span class="case-badge">Detektyw: {html.escape(selected_post['detective_name'])}</span>
                        <span class="case-badge">Wlasciciel: {html.escape(selected_post['owner_name'])}</span>
                        <span class="case-badge">Autor: {html.escape(selected_post['first_name'])} {html.escape(selected_post['last_name'])}</span>
                        <span class="case-badge">Zdjecia: {image_count}/{VEHICLE_RAID_MAX_IMAGES}</span>
                    </div>
                </div>
                <div class="witness-meta">
                    <span>{html.escape(selected_post['created_at'])}</span>
                    <span>Login: {html.escape(selected_post['login'])}</span>
                </div>
            </div>
            <div class="detail-grid">
                <div class="detail-box"><strong>Detektyw prowadzacy</strong>{html.escape(selected_post['detective_name'])}</div>
                <div class="detail-box"><strong>Marka pojazdu</strong>{html.escape(selected_post['vehicle_brand'])}</div>
                <div class="detail-box"><strong>Wlasciciel</strong>{html.escape(selected_post['owner_name'])}</div>
            </div>
            <div class="detail-grid">
                <div class="detail-box"><strong>Opis sytuacji</strong><div style="white-space:pre-wrap">{html.escape(selected_post['situation_description'])}</div></div>
                <div class="detail-box"><strong>Dowody</strong><div style="white-space:pre-wrap">{html.escape(selected_post['evidence_info'])}</div></div>
            </div>
            <div>
                <strong style="display:block;margin-bottom:10px">Zdjecia</strong>
                <div class="witness-gallery">{gallery_html}</div>
            </div>
            {edit_html}
            {delete_html}
        </article>
        """
    body = f"""
    <div class="form-box">
        <div class="action-bar">
            <div>
                <h2>Auta-Napady</h2>
                <p class="muted">Sekcja do wpisow o pojazdach, wlascicielach, opisie sytuacji i zalaczonych dowodach. DTU moze dodawac swoje wpisy i edytowac tylko swoje. Owner ma dodatkowo mozliwosc usuwania wpisow.</p>
            </div>
        </div>
    </div>
    {create_form}
    <div class="form-box">
        <h3>Lista wpisow</h3>
        <div class="case-list">{''.join(cards) or "<div class='empty-state'>Brak wpisow w sekcji Auta-Napady.</div>"}</div>
    </div>
    {detail_html}
    {upload_widget_script()}
    """
    return shell("Auta-Napady", body, user, "/auta-napady")


def create_vehicle_raid_post(user, environ):
    form, files = parse_multipart_form(environ)
    photo_files = limited_uploaded_file_entries(files, "photo_files", VEHICLE_RAID_MAX_IMAGES)
    conn = db()
    conn.execute(
        """
        INSERT INTO vehicle_raid_posts(
            creator_user_id, detective_name, vehicle_brand, owner_name, situation_description,
            evidence_info, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            form.get("detective_name", "").strip(),
            form.get("vehicle_brand", "").strip(),
            form.get("owner_name", "").strip(),
            form.get("situation_description", "").strip(),
            form.get("evidence_info", "").strip(),
            now_text(),
            now_text(),
        ),
    )
    post_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    for file_item in photo_files:
        image_url = save_uploaded_file(file_item, VEHICLE_RAID_UPLOADS_DIR, "/static/uploads/auta-napady")
        if image_url:
            conn.execute(
                "INSERT INTO vehicle_raid_images(post_id, image_url, created_at) VALUES (?, ?, ?)",
                (post_id, image_url, now_text()),
            )
    add_log(conn, user["login"], "create_vehicle_raid_post", f"Dodano wpis auta-napady #{post_id}")
    conn.commit()
    conn.close()
    return redirect("/auta-napady")


def update_vehicle_raid_post(user, environ):
    form, files = parse_multipart_form(environ)
    post_id = form.get("post_id", "").strip()
    conn = db()
    post = conn.execute("SELECT * FROM vehicle_raid_posts WHERE id = ?", (post_id,)).fetchone()
    if not post or not can_edit_vehicle_raid_post(user, post):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Mozesz edytowac tylko swoj wpis auta-napady.</h2></div>", user, "/auta-napady"))
    current_image_count = conn.execute("SELECT COUNT(*) FROM vehicle_raid_images WHERE post_id = ?", (post_id,)).fetchone()[0]
    remaining_slots = max(0, VEHICLE_RAID_MAX_IMAGES - int(current_image_count))
    photo_files = limited_uploaded_file_entries(files, "photo_files", remaining_slots)
    conn.execute(
        """
        UPDATE vehicle_raid_posts
        SET detective_name = ?, vehicle_brand = ?, owner_name = ?, situation_description = ?,
            evidence_info = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            form.get("detective_name", "").strip(),
            form.get("vehicle_brand", "").strip(),
            form.get("owner_name", "").strip(),
            form.get("situation_description", "").strip(),
            form.get("evidence_info", "").strip(),
            now_text(),
            post_id,
        ),
    )
    for file_item in photo_files:
        image_url = save_uploaded_file(file_item, VEHICLE_RAID_UPLOADS_DIR, "/static/uploads/auta-napady")
        if image_url:
            conn.execute(
                "INSERT INTO vehicle_raid_images(post_id, image_url, created_at) VALUES (?, ?, ?)",
                (post_id, image_url, now_text()),
            )
    add_log(conn, user["login"], "update_vehicle_raid_post", f"Zmieniono wpis auta-napady #{post_id}")
    conn.commit()
    conn.close()
    return redirect(f"/auta-napady?id={post_id}")


def delete_vehicle_raid_post(user, environ):
    form = parse_post(environ)
    post_id = form.get("post_id", "").strip()
    conn = db()
    post = conn.execute("SELECT * FROM vehicle_raid_posts WHERE id = ?", (post_id,)).fetchone()
    if not post or not can_delete_vehicle_raid_post(user, post):
        conn.close()
        return response_html(shell("Brak dostepu", "<div class='card center'><h2>Tylko owner moze usuwac wpisy auta-napady.</h2></div>", user, "/auta-napady"))
    image_rows = conn.execute("SELECT image_url FROM vehicle_raid_images WHERE post_id = ?", (post_id,)).fetchall()
    for image_row in image_rows:
        delete_public_upload(image_row["image_url"])
    conn.execute("DELETE FROM vehicle_raid_images WHERE post_id = ?", (post_id,))
    conn.execute("DELETE FROM vehicle_raid_posts WHERE id = ?", (post_id,))
    add_log(conn, user["login"], "delete_vehicle_raid_post", f"Usunieto wpis auta-napady #{post_id}")
    conn.commit()
    conn.close()
    return redirect("/auta-napady")


def settings_page(user):
    conn = db()
    site_title = setting(conn, "site_title")
    panel_name = setting(conn, "panel_name")
    logo_url = setting(conn, "logo_url")
    accent = setting(conn, "accent")
    ranks = conn.execute("SELECT * FROM ranks ORDER BY id ASC").fetchall()
    staff_visible_rank_ids = prosecutor_access_rank_ids(conn)
    request_visible_rank_ids = request_access_rank_ids(conn)
    trader_visible_rank_ids = trader_access_rank_ids(conn)
    trader_archive_visible_rank_ids = trader_archive_access_rank_ids(conn)
    outfits_by_rank = {
        row["id"]: rank_outfit_data(conn, row["id"])
        for row in ranks
    }
    conn.close()
    rank_fields = "".join(
        f"<label>Ranga {index + 1}<input name='rank_{row['id']}' value='{html.escape(row['name'])}' required></label>"
        for index, row in enumerate(ranks)
    )
    staff_access_fields = "".join(
        f"<label class='check-item'><input type='checkbox' name='staff_rank_id' value='{row['id']}'{' checked' if row['id'] in staff_visible_rank_ids else ''}> <span>{html.escape(row['name'])}</span></label>"
        for row in ranks
    )
    request_access_fields = "".join(
        f"<label class='check-item'><input type='checkbox' name='request_rank_id' value='{row['id']}'{' checked' if row['id'] in request_visible_rank_ids else ''}> <span>{html.escape(row['name'])}</span></label>"
        for row in ranks
    )
    trader_access_fields = "".join(
        f"<label class='check-item'><input type='checkbox' name='trader_rank_id' value='{row['id']}'{' checked' if row['id'] in trader_visible_rank_ids else ''}> <span>{html.escape(row['name'])}</span></label>"
        for row in ranks
    )
    trader_archive_access_fields = "".join(
        f"<label class='check-item'><input type='checkbox' name='trader_archive_rank_id' value='{row['id']}'{' checked' if row['id'] in trader_archive_visible_rank_ids else ''}> <span>{html.escape(row['name'])}</span></label>"
        for row in ranks
    )
    outfit_fields = "".join(
        f"""
        <div class="detail-box">
            <strong>{html.escape(row['name'])}</strong>
            <div class="stack">
                <label>Nazwa stroju<input name="outfit_name_{row['id']}" value="{html.escape(outfits_by_rank[row['id']]['name'])}"></label>
                <label>Zdjecie URL<input name="outfit_image_{row['id']}" value="{html.escape(outfits_by_rank[row['id']]['image_url'])}" placeholder="https://..."></label>
                <label>Opis / dodatki<textarea name="outfit_details_{row['id']}" style="min-height:100px">{html.escape(outfits_by_rank[row['id']]['details'])}</textarea></label>
            </div>
        </div>
        """
        for row in ranks
    )
    body = f"""
    <div class="two-col">
        <div class="form-box">
            <h2>Panel i logo</h2>
            <form method="post" action="/settings/save" class="stack">
                <label>Tytul strony<input name="site_title" value="{html.escape(site_title)}" required></label>
                <label>Nazwa panelu<input name="panel_name" value="{html.escape(panel_name)}" required></label>
                <label>Logo URL<input name="logo_url" value="{html.escape(logo_url)}" required></label>
                <label>Kolor akcentu<input name="accent" value="{html.escape(accent)}" required></label>
                <button type="submit">Zapisz wyglad</button>
            </form>
        </div>
        <div class="form-box">
            <h2>8 rang</h2>
            <form method="post" action="/settings/ranks" class="stack">
                {rank_fields}
                <button type="submit">Zapisz rangi</button>
            </form>
        </div>
    </div>
    <div class="form-box">
        <h2>Stroje przypisane do rang</h2>
        <form method="post" action="/settings/outfits" class="stack">
            <div class="detail-grid">
                {outfit_fields}
            </div>
            <button type="submit">Zapisz stroje rang</button>
        </form>
        <p class="muted">Kazda osoba po wejsciu w zakladke Stroje zobaczy tylko stroj przypisany do swojej aktualnej rangi.</p>
    </div>
    <div class="form-box">
        <h2>Uprawnienie do podgladu prokuratorow</h2>
        <form method="post" action="/settings/staff-access" class="stack">
            <div class="check-grid">
                {staff_access_fields}
            </div>
            <button type="submit">Zapisz uprawnienia rang</button>
        </form>
        <p class="muted">Kazde DTU widzi swoich. Tylko DTU z zaznaczonej rangi zobaczy dodatkowo liste prokuratorow.</p>
    </div>
    <div class="form-box">
        <h2>Uprawnienie do wnioskow</h2>
        <form method="post" action="/settings/request-access" class="stack">
            <div class="check-grid">
                {request_access_fields}
            </div>
            <button type="submit">Zapisz dostep do wnioskow</button>
        </form>
        <p class="muted">Zaznaczone rangi zobacza zakladke Wnioski i beda mogly sprawdzac publiczne formularze.</p>
    </div>
    <div class="form-box">
        <h2>Uprawnienie do wszystkich teczek handlarzy</h2>
        <form method="post" action="/settings/trader-access" class="stack">
            <div class="check-grid">
                {trader_access_fields}
            </div>
            <button type="submit">Zapisz dostep do teczek</button>
        </form>
        <p class="muted">Zaznaczone rangi DTU zobacza wszystkie teczki handlarzy, nie tylko swoje. Prokurator i owner widza te sprawy automatycznie.</p>
    </div>
    <div class="form-box">
        <h2>Uprawnienie do archiwum teczek</h2>
        <form method="post" action="/settings/trader-archive-access" class="stack">
            <div class="check-grid">
                {trader_archive_access_fields}
            </div>
            <button type="submit">Zapisz dostep do archiwum</button>
        </form>
        <p class="muted">Zaznaczone rangi DTU zobacza kanal Archiwum i beda mogly przegladac archiwalne teczki handlarzy. Prokurator i owner widza archiwum automatycznie.</p>
    </div>
    """
    return shell("Ustawienia", body, user, "/settings")


def account_page(user):
    discord_status = "Polaczone" if user["discord_connected"] else "Niepolaczone"
    body = f"""
    <div class="welcome-card account-card" style="max-width:760px">
        <img class="avatar-main" src="{html.escape(user['avatar_url'])}" alt="avatar">
        <h2>Ustawienia Konta</h2>
        <p class="muted">Zarzadzaj profilem, powiazaniami i bezpieczenstwem.</p>
        <div class="tab-shell">
            <div class="tabs">
                <button class="tab-title active" type="button" data-tab-target="profil" data-sound="switch_case">Profil</button>
                <button class="tab-title" type="button" data-tab-target="powiazania" data-sound="switch_case">Powiazania</button>
                <button class="tab-title" type="button" data-tab-target="bezpieczenstwo" data-sound="switch_case">Bezpieczenstwo</button>
            </div>
            <div class="tab-panel-grid">
                <section class="tab-panel active" data-tab-panel="profil">
                    <div class="form-box">
                        <h3>Profil</h3>
                        <form method="post" action="/account/profile" class="stack">
                            <label>Imie<input name="first_name" value="{html.escape(user['first_name'])}" required></label>
                            <label>Nazwisko<input name="last_name" value="{html.escape(user['last_name'])}" required></label>
                            <label>Avatar URL<input name="avatar_url" value="{html.escape(user['avatar_url'])}" required></label>
                            <button type="submit">Zapisz profil</button>
                        </form>
                    </div>
                </section>
                <section class="tab-panel" data-tab-panel="powiazania">
                    <div class="form-box">
                        <h3>Powiazania</h3>
                        <form method="post" action="/account/discord" class="stack">
                            <label>Discord tag<input name="discord_tag" value="{html.escape(user['discord_tag'])}" placeholder="nick#1234 albo @nick"></label>
                            <label>Status<input value="{discord_status}" disabled></label>
                            <button type="submit">Polacz Discord</button>
                        </form>
                    </div>
                </section>
                <section class="tab-panel" data-tab-panel="bezpieczenstwo">
                    <div class="form-box">
                        <h3>Bezpieczenstwo</h3>
                        <form method="post" action="/account/password" class="stack">
                            <label>Nowe haslo<input name="password" type="password" required></label>
                            <label>Potwierdz haslo<input name="confirm_password" type="password" required></label>
                            <button type="submit">Zmien haslo</button>
                        </form>
                    </div>
                </section>
            </div>
        </div>
    </div>
    <script>
    (function () {{
        const root = document.currentScript.previousElementSibling;
        if (!root) return;
        const buttons = root.querySelectorAll('[data-tab-target]');
        const panels = root.querySelectorAll('[data-tab-panel]');
        let activePanel = root.querySelector('[data-tab-panel].active') || panels[0];
        function activateTab(button) {{
            const target = button.getAttribute('data-tab-target');
            const nextPanel = Array.from(panels).find((panel) => panel.getAttribute('data-tab-panel') === target);
            if (!nextPanel || nextPanel === activePanel) return;
            buttons.forEach((item) => item.classList.toggle('active', item === button));
            activePanel.classList.remove('active');
            activePanel.classList.add('leaving');
            nextPanel.classList.add('active');
            nextPanel.classList.remove('leaving');
            activePanel = nextPanel;
        }}
        buttons.forEach((button) => {{
            button.addEventListener('click', () => activateTab(button));
        }});
        panels.forEach((panel) => {{
            if (panel !== activePanel) {{
                panel.classList.remove('active');
                panel.classList.add('leaving');
            }}
        }});
    }})();
    </script>
    """
    return shell("Ustawienia Konta", body, user, "/account")


def logs_page(user):
    conn = db()
    logs = conn.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 100").fetchall()
    conn.close()
    rows = "".join(
        f"<tr><td>{html.escape(row['created_at'])}</td><td>{html.escape(row['actor_login'])}</td><td>{html.escape(row['action_name'])}</td><td>{html.escape(row['details'] or '')}</td></tr>"
        for row in logs
    )
    body = f"<div class='form-box table-box scroll-card'><h2>Logi panelu</h2><table><thead><tr><th>Data</th><th>Kto</th><th>Akcja</th><th>Szczegoly</th></tr></thead><tbody>{rows}</tbody></table></div>"
    return shell("Logi", body, user, "/logs")


def public_form_page(message="", is_error=False, selected_type=""):
    conn = db()
    panel_name = html.escape(setting(conn, "panel_name", "WYDZIAL"))
    logo_url = public_asset_url(setting(conn, "logo_url", DEFAULT_LOGO), DEFAULT_LOGO)
    conn.close()
    selected_type = selected_type if selected_type in {"account_request", "rank_change"} else ""
    message_box = ""
    if message:
        css_class = "msg" if is_error else "verify-note"
        message_box = f"<div class='{css_class}'>{html.escape(message)}</div>"
    body = f"""
    <div class="login-page">
        <div class="login-card" style="width:min(920px,100%)">
            <style>
            .request-page-shell{{display:grid;gap:24px}}
            .request-hero{{display:grid;justify-items:center;gap:16px;text-align:center}}
            .request-hero p{{margin:0}}
            .request-subtitle{{max-width:700px;color:#aeb9d6;line-height:1.7;font-size:1.04rem}}
            .request-alert{{padding:18px 22px;border-radius:22px;border:1px solid rgba(70,178,129,.28);background:linear-gradient(180deg, rgba(18,49,42,.92), rgba(13,31,28,.95));color:#e9fff6;line-height:1.7;box-shadow:0 20px 42px rgba(0,0,0,.18)}}
            .request-alert strong{{display:block;color:#ffffff;font-size:1.04rem;margin-bottom:4px}}
            .request-flow{{display:grid;gap:18px}}
            .request-stage,.request-form-shell{{padding:22px;border-radius:26px;background:linear-gradient(180deg, rgba(255,255,255,.05), rgba(255,255,255,.025));border:1px solid rgba(255,255,255,.08);text-align:left;box-shadow:0 22px 48px rgba(0,0,0,.16)}}
            .request-stage-head{{display:grid;gap:8px;margin-bottom:16px}}
            .request-stage-head h2{{margin:0}}
            .request-stage-head p{{margin:0;color:#9aa8c8;line-height:1.6}}
            .request-step{{display:inline-flex;align-items:center;justify-content:center;padding:7px 12px;border-radius:999px;background:rgba(114,156,255,.12);border:1px solid rgba(114,156,255,.18);color:#b8d1ff;letter-spacing:.12em;text-transform:uppercase;font-size:.72rem;font-weight:800;width:max-content}}
            .request-picker{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}}
            .request-card{{display:grid;grid-template-columns:82px 1fr;align-items:center;padding:0;border-radius:24px;border:1px solid rgba(70,108,197,.24);background:linear-gradient(180deg, rgba(10,16,31,.95), rgba(8,13,26,.93));cursor:pointer;overflow:hidden;text-align:left;transition:transform .35s ease, box-shadow .35s ease, border-color .35s ease, background .35s ease}}
            .request-card:hover{{transform:translateY(-2px);border-color:rgba(123,164,255,.56);box-shadow:0 18px 36px rgba(5,14,43,.34)}}
            .request-card.active{{border-color:rgba(145,185,255,.92);box-shadow:0 0 0 1px rgba(145,185,255,.18),0 24px 46px rgba(8,22,64,.42);background:linear-gradient(180deg, rgba(11,19,38,.98), rgba(8,13,26,.96))}}
            .request-card-icon{{min-height:122px;display:grid;place-items:center;background:linear-gradient(180deg, rgba(27,42,89,.96), rgba(17,26,54,.96));color:#97b9f6;font-size:2rem;font-weight:800;letter-spacing:.06em}}
            .request-card-copy{{padding:22px 22px 22px 16px;display:grid;gap:8px}}
            .request-card-copy strong{{display:block;font-size:1.45rem;color:#eef3ff}}
            .request-card-copy span{{display:block;color:#96a4c5;line-height:1.6}}
            .request-card-copy small{{display:block;color:#6f85b8;letter-spacing:.12em;text-transform:uppercase;font-size:.72rem;font-weight:800}}
            .request-form-shell{{display:none;gap:18px}}
            .request-form-shell.active{{display:grid;animation:fadeUp .45s ease}}
            .request-form-head{{display:grid;gap:8px}}
            .request-form-head h2{{margin:0}}
            .request-helper{{padding:15px 16px;border-radius:18px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);color:#dae5ff;line-height:1.7}}
            .request-form-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}}
            .request-form-grid .full{{grid-column:1 / -1}}
            .request-question{{display:none}}
            .request-question.active{{display:grid}}
            .request-submit{{width:100%;padding:15px 18px;font-size:1rem}}
            @media (max-width:760px){{.request-picker,.request-form-grid{{grid-template-columns:1fr}}.request-card-icon{{min-height:96px}}}}
            </style>
            <div class="request-page-shell">
                <div class="request-hero">
                    <div class="login-badge-wrap"><img class="login-badge" src="{logo_url}" alt="logo serwera"></div>
                    <div class="login-copy" style="margin:0">
                        <p class="eyebrow">Publiczny formularz</p>
                        <h1>{panel_name} - Wniosek</h1>
                    </div>
                    <p class="request-subtitle">Wybierz rodzaj sprawy i dopiero wtedy uzupelnij odpowiedni formularz. Calosc jest uproszczona i uporzadkowana, zeby szybko wyslac wniosek bez zbednego chaosu.</p>
                    <div class="request-alert"><strong>Wpis trafia prosto do zarzadu.</strong>Podaj nick Discord, zeby zarzad mogl szybko sie z Toba skontaktowac i dokonczyc weryfikacje.</div>
                </div>
                {message_box}
                <form method="post" action="{PUBLIC_FORM_PATH}" class="request-flow login-form">
                    <input id="request_type_input" type="hidden" name="request_type" value="{selected_type}">
                    <section class="request-stage">
                        <div class="request-stage-head">
                            <span class="request-step">Krok 1</span>
                            <h2>Wybierz rodzaj wniosku</h2>
                            <p>Najpierw zaznacz, czy chcesz poprosic o konto, czy o zmiane rangi. Formularz ponizej otworzy sie automatycznie po wyborze.</p>
                        </div>
                        <div class="request-picker">
                            <button class="request-card" type="button" data-request-type="account_request">
                                <span class="request-card-icon">ID</span>
                                <span class="request-card-copy">
                                    <small>Nowy dostep</small>
                                    <strong>Prosba o konto</strong>
                                    <span>Zloz wniosek o dostep do panelu i podaj dane potrzebne do utworzenia konta.</span>
                                </span>
                            </button>
                            <button class="request-card" type="button" data-request-type="rank_change">
                                <span class="request-card-icon">UP</span>
                                <span class="request-card-copy">
                                    <small>Aktualizacja konta</small>
                                    <strong>Zmiana rangi</strong>
                                    <span>Wyslij prosbe o zmiane rangi i opisz, jaka zmiana ma zostac nadana.</span>
                                </span>
                            </button>
                        </div>
                    </section>
                    <section class="request-form-shell" id="request_form_shell">
                        <div class="request-form-head">
                            <span class="request-step">Krok 2</span>
                            <p class="eyebrow" id="request_form_eyebrow">Wybrana sprawa</p>
                            <h2 id="request_form_title">Uzupelnij formularz</h2>
                        </div>
                        <div class="request-helper" id="request_helper"></div>
                        <div class="request-form-grid">
                            <label>Imie<input name="first_name" required></label>
                            <label>Nazwisko<input name="last_name" required></label>
                            <label>UID<input name="uid_code" required></label>
                            <label>Nick Discord<input name="discord_tag" placeholder="@twojnick albo nick#0001" required></label>
                            <label class="request-question full" data-question="account_request">Jakie konto chcesz?
                                <select name="account_role">
                                    <option value="prokurator">prokurator</option>
                                    <option value="dtu">DTU</option>
                                </select>
                            </label>
                            <label class="request-question full" data-question="rank_change">O jaka range prosisz i dlaczego?
                                <input name="details_rank" placeholder="Np. prosze o zmiane na Ranga 3, bo spelnilem wymagania">
                            </label>
                        </div>
                        <button class="request-submit" type="submit">Wyslij</button>
                    </section>
                </form>
            </div>
        </div>
    </div>
    <script>
    (function () {{
        const typeInput = document.getElementById('request_type_input');
        const formShell = document.getElementById('request_form_shell');
        const helper = document.getElementById('request_helper');
        const formTitle = document.getElementById('request_form_title');
        const formEyebrow = document.getElementById('request_form_eyebrow');
        const cards = document.querySelectorAll('[data-request-type]');
        const questions = document.querySelectorAll('[data-question]');
        const accountRole = document.querySelector('select[name="account_role"]');
        const detailsRank = document.querySelector('input[name="details_rank"]');
        const helperText = {{
            account_request: 'Wpisz imie, nazwisko, UID i nick Discord, a potem wybierz, czy konto ma byc jako prokurator czy DTU.',
            rank_change: 'Wpisz swoje dane, UID i nick Discord, a potem napisz wyraznie, o jaka range prosisz i z jakiego powodu.'
        }};
        const titleText = {{
            account_request: 'Prosba o konto',
            rank_change: 'Zmiana rangi'
        }};
        function selectType(type) {{
            const hasType = type === 'account_request' || type === 'rank_change';
            typeInput.value = type;
            cards.forEach((card) => card.classList.toggle('active', card.getAttribute('data-request-type') === type));
            questions.forEach((question) => question.classList.toggle('active', question.getAttribute('data-question') === type));
            if (formShell) {{
                formShell.classList.toggle('active', hasType);
            }}
            if (helper) {{
                helper.textContent = hasType ? (helperText[type] || '') : '';
            }}
            if (formTitle) {{
                formTitle.textContent = hasType ? (titleText[type] || 'Uzupelnij formularz') : 'Uzupelnij formularz';
            }}
            if (formEyebrow) {{
                formEyebrow.textContent = hasType ? 'Wybrana sprawa' : 'Publiczny formularz';
            }}
            if (accountRole) {{
                accountRole.disabled = type !== 'account_request';
            }}
            if (detailsRank) {{
                detailsRank.disabled = type !== 'rank_change';
            }}
        }}
        cards.forEach((card) => {{
            card.addEventListener('click', () => selectType(card.getAttribute('data-request-type') || 'account_request'));
        }});
        selectType(typeInput.value || '');
    }})();
    </script>
    """
    return shell("Formularz", body)


def source_code_page():
    try:
        code_text = Path(__file__).read_text(encoding="utf-8")
    except OSError as error:
        code_text = f"Nie udalo sie odczytac pliku: {error}"
    escaped_code = html.escape(code_text)
    body = f"""
    <div class="login-page">
        <div class="login-card" style="width:min(1200px,96vw);text-align:left">
            <style>
            .source-shell{{display:grid;gap:18px}}
            .source-actions{{display:flex;gap:12px;flex-wrap:wrap}}
            .source-box{{width:100%;min-height:70vh;padding:18px;border-radius:18px;border:1px solid rgba(255,255,255,.12);background:#0a1020;color:#eef3ff;font:13px/1.55 Consolas, 'Courier New', monospace;white-space:pre;overflow:auto}}
            </style>
            <div class="source-shell">
                <div>
                    <p class="eyebrow">Pelny kod</p>
                    <h1 style="margin:0 0 8px">panel_app_http_public.py</h1>
                    <p class="muted">Kliknij przycisk kopiowania albo zaznacz wszystko w polu ponizej.</p>
                </div>
                <div class="source-actions">
                    <button type="button" onclick="copySourceCode()">Kopiuj caly kod</button>
                    <a class="btn" href="/">Powrot</a>
                </div>
                <textarea id="source_code_box" class="source-box" readonly spellcheck="false">{escaped_code}</textarea>
            </div>
        </div>
    </div>
    <script>
    function copySourceCode() {{
        var box = document.getElementById('source_code_box');
        if (!box) return;
        box.focus();
        box.select();
        box.setSelectionRange(0, box.value.length);
        try {{
            navigator.clipboard.writeText(box.value).then(function () {{
                alert('Kod skopiowany.');
            }}).catch(function () {{
                document.execCommand('copy');
                alert('Kod skopiowany.');
            }});
        }} catch (error) {{
            document.execCommand('copy');
            alert('Kod skopiowany.');
        }}
    }}
    </script>
    """
    return shell("Pelny Kod", body)


def submit_public_request(environ):
    form = parse_post(environ)
    request_type = form.get("request_type", "account_request").strip()
    first_name = form.get("first_name", "").strip()
    last_name = form.get("last_name", "").strip()
    uid_code = form.get("uid_code", "").strip()
    discord_tag = form.get("discord_tag", "").strip()
    account_role = normalize_role_type(form.get("account_role", "member"), "member")
    details_rank = form.get("details_rank", "").strip()
    if request_type not in {"account_request", "rank_change"}:
        request_type = "account_request"
    if account_role not in {"prokurator", "member"}:
        account_role = "member"
    account_role_label = display_role_type(account_role)
    details_value = f"Typ konta: {account_role_label}" if request_type == "account_request" else details_rank
    if not first_name or not last_name or not uid_code or not discord_tag:
        return response_html(public_form_page("Uzupelnij imie, nazwisko, UID i nick Discord.", is_error=True, selected_type=request_type), "400 Bad Request")
    conn = db()
    conn.execute(
        """
        INSERT INTO public_requests(request_type, first_name, last_name, uid_code, discord_tag, details, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 'new', ?)
        """,
        (request_type, first_name, last_name, uid_code, discord_tag, details_value, now_text()),
    )
    add_log(conn, "public_form", "new_request", f"Nowy wniosek: {first_name} {last_name} / {uid_code} / {discord_tag} / {request_type}")
    conn.commit()
    conn.close()
    return response_html(public_form_page("Wniosek zostal zapisany. Owner zobaczy go w panelu."))


def requests_page(user, environ=None):
    conn = db()
    rows = conn.execute("SELECT * FROM public_requests ORDER BY id DESC").fetchall()
    ranks = conn.execute("SELECT * FROM ranks ORDER BY id ASC").fetchall()
    conn.close()
    type_labels = {
        "account_request": "Prosba o konto",
        "rank_change": "Prosba o zmiane rangi",
    }
    starter_rank = ranks[0] if ranks else {"id": 1, "name": "Ranga 1"}
    table_rows = "".join(
        f"""
        <tr>
            <td>{row['id']}</td>
            <td>{html.escape(type_labels.get(row['request_type'] or '', row['request_type'] or ''))}</td>
            <td>{html.escape(row['first_name'] or '')} {html.escape(row['last_name'] or '')}</td>
            <td>{html.escape(row['uid_code'] or '')}</td>
            <td>{html.escape(row['discord_tag'] or '')}</td>
            <td>{html.escape(row['details'] or '') or '-'}</td>
            <td>{html.escape(row['status'] or '')}</td>
            <td>{html.escape(row['created_at'] or '')}</td>
            <td>
                <form method="post" action="/requests/status" style="display:grid;gap:8px">
                    <input type="hidden" name="request_id" value="{row['id']}">
                    <select name="status">
                        <option value="new"{" selected" if row["status"] == "new" else ""}>new</option>
                        <option value="checked"{" selected" if row["status"] == "checked" else ""}>checked</option>
                        <option value="accepted"{" selected" if row["status"] == "accepted" else ""}>accepted</option>
                        <option value="rejected"{" selected" if row["status"] == "rejected" else ""}>rejected</option>
                    </select>
                    <button type="submit">Zapisz</button>
                </form>
                <form method="post" action="/requests/delete" style="margin-top:8px">
                    <input type="hidden" name="request_id" value="{row['id']}">
                    <button type="submit" class="danger">Usun</button>
                </form>
            </td>
        </tr>
        """
        for row in rows
    )
    body = f"""
    <div class="form-box">
        <h2>Publiczny link do formularza</h2>
        <div class="verify-note">Udostepnij ten adres osobom bez konta albo takim, ktorym trzeba dopiero zmienic range:<br><strong>{html.escape(public_url(PUBLIC_FORM_PATH, environ))}</strong></div>
    </div>
    <div class="form-box table-box scroll-card">
        <h2>Wpisy do bazy danych</h2>
        <table>
            <thead><tr><th>ID</th><th>Typ</th><th>Osoba</th><th>UID</th><th>Discord</th><th>Szczegoly</th><th>Status</th><th>Dodano</th><th>Akcje</th></tr></thead>
            <tbody>{table_rows or "<tr><td colspan='9'>Brak zgloszen</td></tr>"}</tbody>
        </table>
    </div>
    <div class="form-box">
        <h2>Utworz konto z poziomu wnioskow</h2>
        <p class="muted">Osoby z dostepem do zakladki Wnioski moga od razu na dole utworzyc konto na strone. To tworzenie jest ograniczone tylko do jednej rangi startowej.</p>
        <form method="post" action="/requests/create-user" class="stack">
            <label>Login<input name="login" required></label>
            <label>UID<input name="uid_code" required></label>
            <label>Imie<input name="first_name" required></label>
            <label>Nazwisko<input name="last_name" required></label>
            <label>Haslo startowe<input name="password" required></label>
            <label>Avatar URL<input name="avatar_url" value="{DEFAULT_AVATAR}" required></label>
            <label>Ranga startowa<input value="{html.escape(starter_rank['name'])}" disabled></label>
            <input type="hidden" name="rank_id" value="{starter_rank['id']}">
            <button type="submit">Utworz konto</button>
        </form>
    </div>
    """
    return shell("Wnioski", body, user, "/requests")


def update_request_status(user, environ):
    form = parse_post(environ)
    request_id = form.get("request_id", "").strip()
    status_value = form.get("status", "new").strip()
    if status_value not in {"new", "checked", "accepted", "rejected"}:
        status_value = "new"
    conn = db()
    row = conn.execute("SELECT * FROM public_requests WHERE id = ?", (request_id,)).fetchone()
    if not row:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono wniosku.</h2></div>", user, "/requests"))
    conn.execute("UPDATE public_requests SET status = ? WHERE id = ?", (status_value, request_id))
    add_log(conn, user["login"], "request_status", f"Wniosek {request_id}: status -> {status_value}")
    conn.commit()
    conn.close()
    return redirect("/requests")


def delete_request(user, environ):
    form = parse_post(environ)
    request_id = form.get("request_id", "").strip()
    conn = db()
    row = conn.execute("SELECT * FROM public_requests WHERE id = ?", (request_id,)).fetchone()
    if not row:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono wniosku.</h2></div>", user, "/requests"))
    conn.execute("DELETE FROM public_requests WHERE id = ?", (request_id,))
    add_log(conn, user["login"], "delete_request", f"Usunieto wniosek {request_id}: {row['first_name']} {row['last_name']} / {row['uid_code']}")
    conn.commit()
    conn.close()
    return redirect("/requests")


def handle_login(environ):
    global DB_READY
    if environ["REQUEST_METHOD"] == "GET":
        return response_html(login_page())
    form = parse_post(environ)
    login = form.get("login", "").strip()
    password = form.get("password", "")
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()
    password_ok = False
    should_upgrade_hash = False
    if row:
        password_ok, should_upgrade_hash = verify_password(password, row["password_hash"])
    if not row or not password_ok:
        conn.close()
        return response_html(login_page("Nieprawidlowy login lub haslo."), "401 Unauthorized")
    if not row["is_active"]:
        conn.close()
        return response_html(login_page("To konto ma zabrany dostep."), "403 Forbidden")
    token = secrets.token_hex(16)
    SESSIONS[token] = {
        "user_id": row["id"],
        "expires_at": datetime.now() + SESSION_LIFETIME,
        "user_agent": environ.get("HTTP_USER_AGENT", "") or "",
    }
    if should_upgrade_hash:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash(password), row["id"]))
    conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now_text(), row["id"]))
    add_log(conn, row["login"], "login", "Zalogowano do panelu")
    conn.commit()
    conn.close()
    secure_cookie = environ.get("wsgi.url_scheme") == "https"
    return response_html(
        login_loading_page(row),
        headers=[("Set-Cookie", session_cookie(token, secure=secure_cookie, max_age=int(SESSION_LIFETIME.total_seconds())))],
    )


def ensure_db_ready():
    if not DB_READY:
        init_db()


def handle_logout(environ):
    jar = cookies.SimpleCookie()
    jar.load(environ.get("HTTP_COOKIE", ""))
    token = jar.get("session_id")
    if token:
        SESSIONS.pop(token.value, None)
    secure_cookie = environ.get("wsgi.url_scheme") == "https"
    return redirect("/login", [("Set-Cookie", session_cookie("deleted", secure=secure_cookie, max_age=0))])


def create_user(user, environ):
    form = parse_post(environ)
    role_type = normalize_role_type(form.get("role_type", "member"), "member")
    if role_type not in {"member", "prokurator", "owner"}:
        role_type = "member"
    conn = db()
    try:
        conn.execute(
            """
            INSERT INTO users(login, uid_code, password_hash, first_name, last_name, avatar_url, rank_id, role_type, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                form.get("login", "").strip(),
                form.get("uid_code", "").strip(),
                password_hash(form.get("password", "")),
                form.get("first_name", "").strip(),
                form.get("last_name", "").strip(),
                form.get("avatar_url", "").strip() or DEFAULT_AVATAR,
                int(form.get("rank_id", "1")),
                role_type,
                now_text(),
            ),
        )
        add_log(conn, user["login"], "create_user", f"Utworzono konto {form.get('login', '').strip()}")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Ten login albo UID juz istnieje.</h2></div>", user, "/users"))
    conn.close()
    return redirect("/users")


def create_user_from_requests(user, environ):
    form = parse_post(environ)
    conn = db()
    starter_rank = conn.execute("SELECT id FROM ranks ORDER BY id ASC LIMIT 1").fetchone()
    starter_rank_id = starter_rank["id"] if starter_rank else 1
    try:
        conn.execute(
            """
            INSERT INTO users(login, uid_code, password_hash, first_name, last_name, avatar_url, rank_id, role_type, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                form.get("login", "").strip(),
                form.get("uid_code", "").strip(),
                password_hash(form.get("password", "")),
                form.get("first_name", "").strip(),
                form.get("last_name", "").strip(),
                form.get("avatar_url", "").strip() or DEFAULT_AVATAR,
                starter_rank_id,
                "member",
                now_text(),
            ),
        )
        add_log(conn, user["login"], "create_user_from_requests", f"Utworzono konto z wnioskow {form.get('login', '').strip()} na jedna range startowa")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Ten login albo UID juz istnieje.</h2></div>", user, "/requests"))
    conn.close()
    return redirect("/requests")


def manage_access(user, environ):
    form = parse_post(environ)
    login = form.get("login", "").strip()
    action_type = form.get("action_type", "")
    conn = db()
    target = conn.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()
    if not target:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono konta.</h2></div>", user, "/users"))
    if target["login"] == user["login"] and action_type in {"delete", "disable"}:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie mozesz usunac ani zablokowac swojego ownera.</h2></div>", user, "/users"))
    if action_type == "disable":
        conn.execute("UPDATE users SET is_active = 0 WHERE login = ?", (login,))
    elif action_type == "enable":
        conn.execute("UPDATE users SET is_active = 1 WHERE login = ?", (login,))
    elif action_type == "delete":
        conn.execute("DELETE FROM users WHERE login = ?", (login,))
    elif action_type == "reset_password":
        new_password = form.get("password", "")
        if not new_password:
            conn.close()
            return response_html(shell("Blad", "<div class='card center'><h2>Przy resecie podaj nowe haslo.</h2></div>", user, "/users"))
        conn.execute("UPDATE users SET password_hash = ? WHERE login = ?", (password_hash(new_password), login))
    add_log(conn, user["login"], action_type, f"Operacja na koncie {login}")
    conn.commit()
    conn.close()
    return redirect("/users")


def change_user_rank(user, environ):
    form = parse_post(environ)
    login = form.get("login", "").strip()
    try:
        rank_id = int(form.get("rank_id", "0"))
    except ValueError:
        rank_id = 0
    conn = db()
    target = conn.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()
    rank = conn.execute("SELECT * FROM ranks WHERE id = ?", (rank_id,)).fetchone()
    if not target or target["role_type"] in {"owner", "prokurator"}:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Range mozna zmieniac tylko kontom typu DTU.</h2></div>", user, "/users"))
    if not rank:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Wybrana ranga nie istnieje.</h2></div>", user, "/users"))
    conn.execute("UPDATE users SET rank_id = ? WHERE login = ?", (rank_id, login))
    add_log(conn, user["login"], "change_rank", f"Zmieniono range konta {login} na {rank['name']}")
    conn.commit()
    conn.close()
    return redirect("/users")


def create_training(user, environ):
    form = parse_post(environ)
    conn = db()
    conn.execute(
        "INSERT INTO trainings(name, drive_url, created_at) VALUES (?, ?, ?)",
        (form.get("name", "").strip(), form.get("drive_url", "").strip(), now_text()),
    )
    add_log(conn, user["login"], "create_training", f"Dodano szkolenie {form.get('name', '').strip()}")
    conn.commit()
    conn.close()
    return redirect("/trainings")


def update_trainings(user, environ):
    form = parse_post(environ)
    conn = db()
    for row in conn.execute("SELECT id FROM trainings ORDER BY id ASC").fetchall():
        value = form.get(f"training_{row['id']}", "").strip()
        link = form.get(f"training_link_{row['id']}", "").strip()
        if value:
            conn.execute("UPDATE trainings SET name = ?, drive_url = ? WHERE id = ?", (value, link, row["id"]))
    add_log(conn, user["login"], "update_trainings", "Zmieniono nazwy szkolen")
    conn.commit()
    conn.close()
    return redirect("/trainings")


def assign_training(user, environ):
    form = parse_post_multi(environ)
    user_id = int((form.get("user_id") or ["0"])[0])
    selected_training_values = form.get("training_id", [])
    action_type = (form.get("action_type") or ["grant"])[0]
    conn = db()
    target_user = conn.execute(
        "SELECT first_name, last_name FROM users WHERE id = ? AND role_type != 'owner'",
        (user_id,),
    ).fetchone()
    all_training_rows = conn.execute("SELECT id, name FROM trainings ORDER BY id ASC").fetchall()
    all_training_map = {row["id"]: row["name"] for row in all_training_rows}
    if "ALL" in selected_training_values:
        if user["role_type"] == "owner":
            training_ids = list(all_training_map.keys())
        else:
            training_ids = list(instructor_training_ids(conn, user["id"]))
    else:
        training_ids = []
        for value in selected_training_values:
            try:
                training_id = int(value)
            except ValueError:
                continue
            if training_id in all_training_map:
                training_ids.append(training_id)
    training_ids = list(dict.fromkeys(training_ids))
    if not target_user or not training_ids:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono pracownika albo nie wybrano szkolenia.</h2></div>", user, "/trainings"))
    if user["role_type"] != "owner":
        allowed_ids = instructor_training_ids(conn, user["id"])
        if any(training_id not in allowed_ids for training_id in training_ids):
            conn.close()
            return response_html(shell("Brak dostepu", "<div class='card center'><h2>Możesz zarzadzac tylko szkoleniami, przy ktorych jestes szkoleniowcem.</h2></div>", user, "/trainings"))
    if action_type == "grant":
        for training_id in training_ids:
            conn.execute(
                "INSERT OR IGNORE INTO training_passes(user_id, training_id, created_at) VALUES (?, ?, ?)",
                (user_id, training_id, now_text()),
            )
        action_text = "Nadano szkolenie"
    else:
        for training_id in training_ids:
            conn.execute(
                "DELETE FROM training_passes WHERE user_id = ? AND training_id = ?",
                (user_id, training_id),
            )
        action_text = "Odebrano szkolenie"
    add_log(
        conn,
        user["login"],
        "assign_training",
        f"{action_text}: {target_user['first_name']} {target_user['last_name']} -> {', '.join(all_training_map[training_id] for training_id in training_ids)}",
    )
    conn.commit()
    conn.close()
    return redirect("/trainings")


def manage_training_instructors(user, environ):
    form = parse_post_multi(environ)
    user_id = int((form.get("user_id") or ["0"])[0])
    selected_training_values = form.get("training_id", [])
    action_type = (form.get("action_type") or ["assign"])[0]
    conn = db()
    target_user = conn.execute(
        "SELECT first_name, last_name FROM users WHERE id = ? AND role_type != 'owner'",
        (user_id,),
    ).fetchone()
    if not target_user:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Nie znaleziono szkoleniowca.</h2></div>", user, "/trainings"))
    all_training_rows = conn.execute("SELECT id, name FROM trainings ORDER BY id ASC").fetchall()
    all_training_map = {row["id"]: row["name"] for row in all_training_rows}
    if "ALL" in selected_training_values:
        training_ids = list(all_training_map.keys())
    else:
        training_ids = []
        for value in selected_training_values:
            try:
                training_id = int(value)
            except ValueError:
                continue
            if training_id in all_training_map:
                training_ids.append(training_id)
    training_ids = list(dict.fromkeys(training_ids))
    if not training_ids:
        conn.close()
        return response_html(shell("Blad", "<div class='card center'><h2>Wybierz przynajmniej jedno szkolenie.</h2></div>", user, "/trainings"))
    if action_type == "assign":
        for training_id in training_ids:
            conn.execute(
                "INSERT OR IGNORE INTO training_instructors(user_id, training_id, created_at) VALUES (?, ?, ?)",
                (user_id, training_id, now_text()),
            )
        add_log(
            conn,
            user["login"],
            "assign_instructor",
            f"Przypisano szkoleniowca {target_user['first_name']} {target_user['last_name']} do szkolen: {', '.join(all_training_map[training_id] for training_id in training_ids)}",
        )
    else:
        for training_id in training_ids:
            conn.execute("DELETE FROM training_instructors WHERE user_id = ? AND training_id = ?", (user_id, training_id))
        add_log(
            conn,
            user["login"],
            "remove_instructor",
            f"Usunieto szkoleniowca {target_user['first_name']} {target_user['last_name']} ze szkolen: {', '.join(all_training_map[training_id] for training_id in training_ids)}",
        )
    conn.commit()
    conn.close()
    return redirect("/trainings")


def save_settings(user, environ):
    form = parse_post(environ)
    conn = db()
    for key in ["site_title", "panel_name", "logo_url", "accent"]:
        set_setting(conn, key, form.get(key, "").strip())
    add_log(conn, user["login"], "save_settings", "Zmieniono ustawienia panelu")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_ranks(user, environ):
    form = parse_post(environ)
    conn = db()
    for row in conn.execute("SELECT id FROM ranks ORDER BY id ASC").fetchall():
        value = form.get(f"rank_{row['id']}", "").strip()
        if value:
            conn.execute("UPDATE ranks SET name = ? WHERE id = ?", (value, row["id"]))
    add_log(conn, user["login"], "save_ranks", "Zmieniono 8 rang")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_outfits(user, environ):
    form = parse_post(environ)
    conn = db()
    for row in conn.execute("SELECT id FROM ranks ORDER BY id ASC").fetchall():
        rank_id = row["id"]
        set_setting(conn, f"rank_outfit_name_{rank_id}", form.get(f"outfit_name_{rank_id}", "").strip())
        set_setting(conn, f"rank_outfit_image_{rank_id}", form.get(f"outfit_image_{rank_id}", "").strip())
        set_setting(conn, f"rank_outfit_details_{rank_id}", form.get(f"outfit_details_{rank_id}", "").strip())
    add_log(conn, user["login"], "save_outfits", "Zmieniono stroje przypisane do rang")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_staff_access(user, environ):
    form = parse_post_multi(environ)
    selected_values = form.get("staff_rank_id", [])
    rank_ids = []
    for value in selected_values:
        try:
            rank_ids.append(str(int(value)))
        except ValueError:
            continue
    conn = db()
    set_setting(conn, "member_staff_rank_ids", ",".join(dict.fromkeys(rank_ids)))
    add_log(conn, user["login"], "save_staff_access", "Zmieniono rangi z dostepem do podgladu prokuratorow")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_request_access(user, environ):
    form = parse_post_multi(environ)
    selected_values = form.get("request_rank_id", [])
    rank_ids = []
    for value in selected_values:
        try:
            rank_ids.append(str(int(value)))
        except ValueError:
            continue
    conn = db()
    set_setting(conn, "member_request_rank_ids", ",".join(dict.fromkeys(rank_ids)))
    add_log(conn, user["login"], "save_request_access", "Zmieniono rangi z dostepem do wnioskow")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_trader_access(user, environ):
    form = parse_post_multi(environ)
    selected_values = form.get("trader_rank_id", [])
    rank_ids = []
    for value in selected_values:
        try:
            rank_ids.append(str(int(value)))
        except ValueError:
            continue
    conn = db()
    set_setting(conn, "member_trader_rank_ids", ",".join(dict.fromkeys(rank_ids)))
    add_log(conn, user["login"], "save_trader_access", "Zmieniono rangi z dostepem do wszystkich teczek handlarzy")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_trader_archive_access(user, environ):
    form = parse_post_multi(environ)
    selected_values = form.get("trader_archive_rank_id", [])
    rank_ids = []
    for value in selected_values:
        try:
            rank_ids.append(str(int(value)))
        except ValueError:
            continue
    conn = db()
    set_setting(conn, "member_trader_archive_rank_ids", ",".join(dict.fromkeys(rank_ids)))
    add_log(conn, user["login"], "save_trader_archive_access", "Zmieniono rangi z dostepem do archiwum teczek handlarzy")
    conn.commit()
    conn.close()
    return redirect("/settings")


def save_profile(user, environ):
    form = parse_post(environ)
    conn = db()
    conn.execute(
        "UPDATE users SET first_name = ?, last_name = ?, avatar_url = ? WHERE id = ?",
        (form.get("first_name", "").strip(), form.get("last_name", "").strip(), form.get("avatar_url", "").strip(), user["id"]),
    )
    add_log(conn, user["login"], "save_profile", "Uzytkownik zmienil dane profilu")
    conn.commit()
    conn.close()
    return redirect("/account")


def save_discord(user, environ):
    form = parse_post(environ)
    conn = db()
    tag = form.get("discord_tag", "").strip()
    conn.execute("UPDATE users SET discord_tag = ?, discord_connected = ? WHERE id = ?", (tag, 1 if tag else 0, user["id"]))
    add_log(conn, user["login"], "discord_link", f"Powiazano Discord: {tag or 'brak'}")
    conn.commit()
    conn.close()
    return redirect("/account")


def save_password(user, environ):
    form = parse_post(environ)
    password = form.get("password", "")
    confirm = form.get("confirm_password", "")
    if password != confirm or not password:
        return response_html(shell("Blad", "<div class='card center'><h2>Hasla musza byc takie same.</h2></div>", user, "/account"))
    conn = db()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash(password), user["id"]))
    add_log(conn, user["login"], "change_password", "Uzytkownik zmienil swoje haslo")
    conn.commit()
    conn.close()
    return redirect("/account")


def app(environ, start_response):
    ensure_db_ready()
    path = environ.get("PATH_INFO", "/")
    method = environ.get("REQUEST_METHOD", "GET")
    environ["wsgi.url_scheme"] = ACTIVE_URL_SCHEME

    if path.startswith("/static/") and method == "GET":
        status, headers, body = serve_static(path)
    elif path == "/handlarze/file" and method == "GET":
        status, headers, body = serve_handlarze_file(environ)
    elif path == "/pelny-kod" and method == "GET":
        status, headers, body = response_html(source_code_page())
    elif path == "/formularz" and method == "GET":
        status, headers, body = redirect(PUBLIC_FORM_PATH)
    elif path == "/formularz" and method == "POST":
        status, headers, body = redirect(PUBLIC_FORM_PATH)
    elif path == PUBLIC_FORM_PATH and method == "GET":
        status, headers, body = response_html(public_form_page())
    elif path == PUBLIC_FORM_PATH and method == "POST":
        status, headers, body = submit_public_request(environ)
    elif path == "/login":
        status, headers, body = handle_login(environ)
    elif path == "/logout":
        status, headers, body = handle_logout(environ)
    else:
        user, gate = require_login(environ)
        if gate:
            status, headers, body = gate
        elif user is None:
            status, headers, body = redirect("/login")
        elif path == "/" and method == "GET":
            status, headers, body = response_html(home_page(user))
        elif path == "/account" and method == "GET":
            status, headers, body = response_html(account_page(user))
        elif path == "/stroje" and method == "GET":
            status, headers, body = response_html(outfits_page(user))
        elif path == "/account/profile" and method == "POST":
            status, headers, body = save_profile(user, environ)
        elif path == "/account/discord" and method == "POST":
            status, headers, body = save_discord(user, environ)
        elif path == "/account/password" and method == "POST":
            status, headers, body = save_password(user, environ)
        elif path == "/swiadkowie-koronni" and method == "GET":
            status, headers, body = response_html(crown_witness_page(user, environ))
        elif path == "/swiadkowie-koronni/create" and method == "POST":
            if user_can_create_crown_witnesses(user):
                status, headers, body = create_crown_witness_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/swiadkowie-koronni/update" and method == "POST":
            if user_can_view_crown_witnesses(user):
                status, headers, body = update_crown_witness_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/swiadkowie-koronni/delete" and method == "POST":
            if user_can_view_crown_witnesses(user):
                status, headers, body = delete_crown_witness_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/auta-napady" and method == "GET":
            status, headers, body = response_html(vehicle_raids_page(user, environ))
        elif path == "/auta-napady/create" and method == "POST":
            if user_can_create_vehicle_raids(user):
                status, headers, body = create_vehicle_raid_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/auta-napady/update" and method == "POST":
            if user_can_view_vehicle_raids(user):
                status, headers, body = update_vehicle_raid_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/auta-napady/delete" and method == "POST":
            if user_can_view_vehicle_raids(user):
                status, headers, body = delete_vehicle_raid_post(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Ta sekcja jest niedostepna dla Twojego konta.</h2></div>", user, "/"))
        elif path == "/handlarze/messages" and method == "GET":
            status, headers, body = trader_chat_updates(user, environ)
        elif path == "/handlarze" and method == "GET":
            status, headers, body = response_html(traders_page(user, environ))
        elif path == "/handlarze/archiwum" and method == "GET":
            status, headers, body = response_html(traders_page(user, environ, archive_mode=True))
        elif path == "/handlarze/create" and method == "POST":
            if user["role_type"] == "prokurator":
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Prokurator nie tworzy nowych teczek handlarzy.</h2></div>", user, "/handlarze"))
            else:
                status, headers, body = create_trader_case(user, environ)
        elif path == "/handlarze/claim" and method == "POST":
            if user["role_type"] != "prokurator":
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Tylko prokurator moze przejac teczke.</h2></div>", user, "/handlarze"))
            else:
                status, headers, body = claim_trader_case(user, environ)
        elif path == "/handlarze/status" and method == "POST":
            status, headers, body = update_trader_case_status(user, environ)
        elif path == "/handlarze/delete" and method == "POST":
            status, headers, body = delete_trader_case(user, environ)
        elif path == "/handlarze/message" and method == "POST":
            status, headers, body = add_trader_case_message(user, environ)
        elif path == "/trainings" and method == "GET":
            if user["role_type"] == "prokurator":
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Konto prokurator nie ma dostepu do szkolen.</h2></div>", user, "/"))
            else:
                status, headers, body = response_html(trainings_page(user))
        elif path == "/assign-training" and method == "GET":
            if user["role_type"] == "prokurator":
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Konto prokurator nie ma dostepu do tej sekcji.</h2></div>", user, "/"))
            else:
                status, headers, body = response_html(instructor_assign_page(user))
        elif path == "/trainings/create" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else create_training(owner, environ)
        elif path == "/trainings/update" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else update_trainings(owner, environ)
        elif path == "/trainings/assign" and method == "POST":
            status, headers, body = assign_training(user, environ)
        elif path == "/trainings/instructors" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else manage_training_instructors(owner, environ)
        elif path in ("/users", "/pracownicy/lista_pracownikow.php") and method == "GET":
            if user["role_type"] == "owner":
                status, headers, body = response_html(users_page(user))
            elif user["role_type"] == "prokurator":
                status, headers, body = response_html(prosecutor_staff_page(user))
            else:
                status, headers, body = response_html(member_staff_page_v2(user))
        elif path in ("/users/create", "/pracownicy/utworz_konto.php") and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else create_user(owner, environ)
        elif path in ("/users/access", "/pracownicy/zarzadzaj_dostepem.php") and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else manage_access(owner, environ)
        elif path == "/users/rank" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else change_user_rank(owner, environ)
        elif path == "/settings" and method == "GET":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else response_html(settings_page(owner))
        elif path == "/settings/save" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_settings(owner, environ)
        elif path == "/settings/ranks" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_ranks(owner, environ)
        elif path == "/settings/outfits" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_outfits(owner, environ)
        elif path == "/settings/staff-access" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_staff_access(owner, environ)
        elif path == "/settings/request-access" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_request_access(owner, environ)
        elif path == "/settings/trader-access" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_trader_access(owner, environ)
        elif path == "/settings/trader-archive-access" and method == "POST":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else save_trader_archive_access(owner, environ)
        elif path == "/logs" and method == "GET":
            owner, owner_gate = require_owner(environ)
            status, headers, body = owner_gate if owner_gate else response_html(logs_page(owner))
        elif path == "/requests" and method == "GET":
            conn = db()
            can_view_requests = user_can_view_requests(conn, user)
            conn.close()
            if can_view_requests:
                status, headers, body = response_html(requests_page(user, environ))
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie masz dostepu do wnioskow.</h2></div>", user, "/"))
        elif path == "/requests/status" and method == "POST":
            conn = db()
            can_view_requests = user_can_view_requests(conn, user)
            conn.close()
            if can_view_requests:
                status, headers, body = update_request_status(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie masz dostepu do wnioskow.</h2></div>", user, "/"))
        elif path == "/requests/create-user" and method == "POST":
            conn = db()
            can_view_requests = user_can_view_requests(conn, user)
            conn.close()
            if can_view_requests:
                status, headers, body = create_user_from_requests(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie masz dostepu do wnioskow.</h2></div>", user, "/"))
        elif path == "/requests/delete" and method == "POST":
            conn = db()
            can_view_requests = user_can_view_requests(conn, user)
            conn.close()
            if can_view_requests:
                status, headers, body = delete_request(user, environ)
            else:
                status, headers, body = response_html(shell("Brak dostepu", "<div class='card center'><h2>Nie masz dostepu do wnioskow.</h2></div>", user, "/"))
        else:
            status, headers, body = response_html(
                shell("404", "<div class='card center'><h2>Nie znaleziono strony.</h2></div>", user, "/"),
                "404 Not Found",
            )

    start_response(status, headers)
    return body


if __name__ == "__main__":
    init_db()
    local_url = f"http://127.0.0.1:{PORT}/"
    public_panel_url = public_url("/")
    public_form_url = public_url(PUBLIC_FORM_PATH)
    print(f"Panel dziala na {public_url('/')}")
    print(f"Lokalnie: {local_url}")
    print(f"Link HTTP do udostepnienia: {public_panel_url}")
    print(f"Link HTTP do formularza: {public_form_url}")
    print("Jesli osoby spoza Twojej sieci maja wejsc na strone, ustaw PANEL_PUBLIC_HOST na publiczne IP albo domene")
    print(f"i przekieruj port {PORT} w routerze oraz przepusc go w zaporze Windows.")
    print(f"Login owner: {OWNER_LOGIN}")
    print(f"Haslo owner: {OWNER_PASSWORD}")
    with make_server(HOST, PORT, app) as server:
        server.serve_forever()
