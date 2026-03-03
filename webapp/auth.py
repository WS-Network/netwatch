"""
NetWatch Authentication & User Management
==========================================
SQLite-based user database with password hashing and role management.
Supports multitenancy — each user has isolated device/analysis data.
"""

import os
import sqlite3
import hashlib
import secrets
import time
from datetime import datetime
from contextlib import contextmanager

# ── Database path ─────────────────────────────────────────────────────────
DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "output")
DB_PATH = os.path.join(DB_DIR, "netwatch_users.db")


@contextmanager
def get_db():
    """Thread-safe SQLite connection context manager."""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create tables if they don't exist."""
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                email       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                password    TEXT    NOT NULL,
                salt        TEXT    NOT NULL,
                role        TEXT    NOT NULL DEFAULT 'user',
                full_name   TEXT    DEFAULT '',
                created_at  TEXT    NOT NULL,
                last_login  TEXT,
                is_active   INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS login_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER,
                ip_address  TEXT,
                success     INTEGER NOT NULL DEFAULT 1,
                timestamp   TEXT    NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        """)


# ── Password hashing ─────────────────────────────────────────────────────

def _hash_password(password: str, salt: str) -> str:
    """SHA-256 hash with salt and iterations."""
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations=100_000,
    )
    return key.hex()


def _generate_salt() -> str:
    return secrets.token_hex(32)


# ── User CRUD ─────────────────────────────────────────────────────────────

def create_user(username: str, email: str, password: str,
                role: str = "user", full_name: str = "") -> dict:
    """
    Create a new user.  Returns user dict on success.
    Raises ValueError on validation failure or duplicate.
    """
    username = username.strip()
    email = email.strip().lower()
    full_name = full_name.strip()

    if not username or len(username) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if not email or "@" not in email:
        raise ValueError("A valid email address is required.")
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters.")
    if role not in ("admin", "user"):
        role = "user"

    salt = _generate_salt()
    pw_hash = _hash_password(password, salt)
    now = datetime.utcnow().isoformat()

    with get_db() as conn:
        # Auto-promote first user to admin
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            role = "admin"

        try:
            conn.execute(
                """INSERT INTO users (username, email, password, salt, role,
                                     full_name, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (username, email, pw_hash, salt, role, full_name, now),
            )
        except sqlite3.IntegrityError as e:
            err = str(e).lower()
            if "username" in err:
                raise ValueError("Username already taken.")
            if "email" in err:
                raise ValueError("Email already registered.")
            raise ValueError("Account creation failed.")

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return _row_to_dict(user)


def authenticate(username_or_email: str, password: str,
                 client_ip: str = "") -> dict:
    """
    Authenticate user.  Returns user dict on success.
    Raises ValueError on failure.
    """
    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (username_or_email, username_or_email.lower()),
        ).fetchone()

        if not user:
            _log_login(conn, None, client_ip, success=False)
            raise ValueError("Invalid username or password.")

        if not user["is_active"]:
            raise ValueError("Account is disabled. Contact an administrator.")

        pw_hash = _hash_password(password, user["salt"])
        if pw_hash != user["password"]:
            _log_login(conn, user["id"], client_ip, success=False)
            raise ValueError("Invalid username or password.")

        # Update last_login
        now = datetime.utcnow().isoformat()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?",
                      (now, user["id"]))
        _log_login(conn, user["id"], client_ip, success=True)

        return _row_to_dict(user)


def get_user(user_id: int) -> dict | None:
    """Get user by ID."""
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?",
                           (user_id,)).fetchone()
        return _row_to_dict(row) if row else None


def get_user_by_username(username: str) -> dict | None:
    """Get user by username."""
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?",
                           (username,)).fetchone()
        return _row_to_dict(row) if row else None


def list_users() -> list:
    """List all users (admin use)."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, username, email, role, full_name, created_at, "
            "last_login, is_active FROM users ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


def update_user(user_id: int, **fields) -> dict | None:
    """
    Update user fields.  Allowed: email, full_name, role, is_active.
    If 'password' is provided, it will be re-hashed.
    """
    allowed = {"email", "full_name", "role", "is_active", "password"}
    updates = {k: v for k, v in fields.items() if k in allowed and v is not None}

    if not updates:
        return get_user(user_id)

    with get_db() as conn:
        if "password" in updates:
            salt = _generate_salt()
            pw_hash = _hash_password(updates.pop("password"), salt)
            conn.execute("UPDATE users SET password = ?, salt = ? WHERE id = ?",
                         (pw_hash, salt, user_id))

        if updates:
            cols = ", ".join(f"{k} = ?" for k in updates)
            vals = list(updates.values()) + [user_id]
            conn.execute(f"UPDATE users SET {cols} WHERE id = ?", vals)

        row = conn.execute("SELECT * FROM users WHERE id = ?",
                           (user_id,)).fetchone()
        return _row_to_dict(row) if row else None


def delete_user(user_id: int) -> bool:
    """Delete a user (admin only)."""
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return True


def user_count() -> int:
    """Return total number of users."""
    with get_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


# ── Helpers ───────────────────────────────────────────────────────────────

def _row_to_dict(row) -> dict:
    """Convert a sqlite3.Row to a safe dict (no password/salt)."""
    if not row:
        return {}
    d = dict(row)
    d.pop("password", None)
    d.pop("salt", None)
    return d


def _log_login(conn, user_id, ip, success=True):
    """Record a login attempt."""
    conn.execute(
        "INSERT INTO login_log (user_id, ip_address, success, timestamp) "
        "VALUES (?, ?, ?, ?)",
        (user_id, ip, int(success), datetime.utcnow().isoformat()),
    )
