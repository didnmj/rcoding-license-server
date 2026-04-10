import sqlite3
import datetime
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(__file__).parent / "license.db"


def init_db():
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS licenses (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                hwid         TEXT NOT NULL,
                license_key  TEXT NOT NULL UNIQUE,
                customer     TEXT DEFAULT '',
                program      TEXT DEFAULT 'rcoding',
                plan         TEXT NOT NULL,
                days         INTEGER NOT NULL,
                issued_at    TEXT NOT NULL,
                expires_at   TEXT NOT NULL,
                is_active    INTEGER DEFAULT 1,
                note         TEXT DEFAULT '',
                last_seen    TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS blacklist (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                hwid      TEXT NOT NULL UNIQUE,
                reason    TEXT DEFAULT '',
                added_at  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS verify_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                hwid       TEXT,
                program    TEXT,
                result     TEXT,
                ip         TEXT,
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS programs (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                code         TEXT NOT NULL UNIQUE,
                name         TEXT NOT NULL,
                version      TEXT NOT NULL DEFAULT '1.0.0',
                download_url TEXT DEFAULT '',
                changelog    TEXT DEFAULT '',
                updated_at   TEXT NOT NULL
            );
            INSERT OR IGNORE INTO programs (code, name, version, updated_at)
            VALUES ('rcoding', 'Rcoding Image Generator', '2.0.0', datetime('now'));
        """)


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def add_license(hwid, license_key, customer, program, plan, days, expires_at, note=""):
    issued = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO licenses (hwid,license_key,customer,program,plan,days,issued_at,expires_at,note) VALUES (?,?,?,?,?,?,?,?,?)",
            (hwid.upper(), license_key, customer, program, plan, days, issued, expires_at, note)
        )


def get_license_by_hwid(hwid, program='rcoding'):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM licenses WHERE hwid=? AND program=? AND is_active=1 ORDER BY id DESC LIMIT 1",
            (hwid.upper(), program)
        ).fetchone()


def get_all_licenses(program=None):
    with get_conn() as conn:
        if program:
            rows = conn.execute("SELECT * FROM licenses WHERE program=? ORDER BY id DESC", (program,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def revoke_license(lid):
    with get_conn() as conn:
        conn.execute("UPDATE licenses SET is_active=0 WHERE id=?", (lid,))


def restore_license(lid):
    with get_conn() as conn:
        conn.execute("UPDATE licenses SET is_active=1 WHERE id=?", (lid,))


def update_last_seen(hwid, program):
    now = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "UPDATE licenses SET last_seen=? WHERE hwid=? AND program=? AND is_active=1",
            (now, hwid.upper(), program)
        )


def add_blacklist(hwid, reason=""):
    added = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blacklist (hwid,reason,added_at) VALUES (?,?,?)",
            (hwid.upper(), reason, added)
        )


def remove_blacklist(hwid):
    with get_conn() as conn:
        conn.execute("DELETE FROM blacklist WHERE hwid=?", (hwid.upper(),))


def is_blacklisted(hwid):
    with get_conn() as conn:
        return conn.execute("SELECT 1 FROM blacklist WHERE hwid=?", (hwid.upper(),)).fetchone() is not None


def get_all_blacklist():
    with get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM blacklist ORDER BY id DESC").fetchall()]


def add_log(hwid, program, result, ip):
    now = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO verify_log (hwid,program,result,ip,created_at) VALUES (?,?,?,?,?)",
            (hwid, program, result, ip, now)
        )


def get_recent_logs(limit=100):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM verify_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


def get_program(code):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM programs WHERE code=?", (code,)).fetchone()
        return dict(row) if row else None


def update_program_version(code, version, download_url, changelog):
    now = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "UPDATE programs SET version=?,download_url=?,changelog=?,updated_at=? WHERE code=?",
            (version, download_url, changelog, now, code)
        )


def get_all_programs():
    with get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM programs ORDER BY id").fetchall()]


def add_program(code, name, version="1.0.0"):
    now = datetime.datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO programs (code,name,version,updated_at) VALUES (?,?,?,?)",
            (code, name, version, now)
        )
