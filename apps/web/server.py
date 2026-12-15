"""TIME-SWAP Security-Hardened Web Dashboard & REST API Server.

Security properties:
- Optional TLS (HTTPS) via ssl.SSLContext
- Strict Content-Security-Policy, X-Frame-Options, nosniff, HSTS, Referrer-Policy
- CSRF token enforcement on state-changing routes
- HttpOnly, SameSite=Strict session cookies
- Authentication rate limiting with lockout
- Input validation & output HTML escaping
- Zero secret logging (private keys, passwords, user codes, plaintext files are never logged or accepted)
- SQLite persistence for accounts, public keys, devices, container metadata, and audit history
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

SDK_PATH = Path(__file__).resolve().parents[2] / "sdk" / "python"
if str(SDK_PATH) not in sys.path:
    sys.path.insert(0, str(SDK_PATH))

from timeswap_ctgraph.anti_clone import (
    ContainerIdentityRegistry,
    verify_container_authenticity,
)
from timeswap_ctgraph.container import inspect_container
from timeswap_ctgraph.errors import CtgraphError
from timeswap_ctgraph.openssl_backend import PublicKeyBundle, argon2id_derive

STATIC_DIR = Path(__file__).resolve().parent / "static"
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,48}$")
CONTAINER_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,64}$")

FORBIDDEN_LOG_KEYS = {
    "password",
    "passphrase",
    "private_key",
    "ed25519_seed_b64",
    "x25519_secret_b64",
    "mlkem768_dk_b64",
    "user_code",
    "secret",
    "plaintext",
}


def redact_for_audit(data: Any) -> Any:
    if isinstance(data, dict):
        return {
            k: ("[REDACTED]" if k.lower() in FORBIDDEN_LOG_KEYS else redact_for_audit(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_for_audit(v) for v in data]
    return data


class TimeSwapWebState:
    def __init__(self, db_path: str | Path, storage_dir: str | Path, use_tls: bool = False) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.use_tls = use_tls
        self.lock = threading.Lock()
        self.sessions: Dict[str, dict] = {}
        self.auth_attempts: Dict[str, list[float]] = {}
        self.quarantine_dir = self.storage_dir.parent / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.identity_registry = ContainerIdentityRegistry(self.storage_dir.parent / "identity_registry.json")
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    salt_b64 TEXT NOT NULL,
                    pw_hash_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS public_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    fingerprint TEXT UNIQUE NOT NULL,
                    bundle_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS containers (
                    container_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    active_key_version INTEGER NOT NULL,
                    cipher TEXT NOT NULL,
                    kem_mode TEXT NOT NULL,
                    integrity_valid INTEGER NOT NULL,
                    signature_status TEXT NOT NULL,
                    recovery_status TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                );
                """
            )
            self.conn.commit()

    def log_audit(self, actor: str, action: str, detail: dict) -> None:
        clean = json.dumps(redact_for_audit(detail), sort_keys=True)
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self.lock:
            self.conn.execute(
                "INSERT INTO audit_logs (timestamp, actor, action, detail_json) VALUES (?, ?, ?, ?)",
                (ts, actor, action, clean),
            )
            self.conn.commit()

    def check_rate_limit(self, key: str, max_requests: int = 5, window_secs: int = 60) -> Tuple[bool, int]:
        now = time.monotonic()
        with self.lock:
            recent = [t for t in self.auth_attempts.get(key, []) if now - t < window_secs]
            if len(recent) >= max_requests:
                self.auth_attempts[key] = recent
                retry_after = max(1, int(window_secs - (now - recent[0])))
                return False, retry_after
            recent.append(now)
            self.auth_attempts[key] = recent
            return True, 0

    def register_account(self, username: str, password: str) -> None:
        if not USERNAME_RE.match(username):
            raise ValueError("Invalid username format")
        if len(password) < 10:
            raise ValueError("Password must be at least 10 characters")
        salt = os.urandom(16)
        pw_hash = argon2id_derive(password.encode("utf-8"), salt)
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self.lock:
            self.conn.execute(
                "INSERT INTO accounts (username, salt_b64, pw_hash_b64, created_at) VALUES (?, ?, ?, ?)",
                (
                    username,
                    base64.b64encode(salt).decode("ascii"),
                    base64.b64encode(pw_hash).decode("ascii"),
                    ts,
                ),
            )
            self.conn.commit()
        self.log_audit(username, "account_registered", {"username": username})

    def authenticate(self, username: str, password: str) -> Optional[dict]:
        with self.lock:
            row = self.conn.execute(
                "SELECT username, salt_b64, pw_hash_b64 FROM accounts WHERE username = ?",
                (username,),
            ).fetchone()
        if not row:
            return None
        salt = base64.b64decode(row["salt_b64"])
        expected = base64.b64decode(row["pw_hash_b64"])
        actual = argon2id_derive(password.encode("utf-8"), salt)
        if not hmac.compare_digest(actual, expected):
            return None

        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        exp = datetime.now(timezone.utc) + timedelta(hours=2)
        session = {"sid": sid, "username": username, "csrf": csrf, "expires_at": exp}
        with self.lock:
            self.sessions[sid] = session
        self.log_audit(username, "login_success", {"username": username})
        return session

    def get_session(self, sid: Optional[str]) -> Optional[dict]:
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
            if not s:
                return None
            if datetime.now(timezone.utc) > s["expires_at"]:
                del self.sessions[sid]
                return None
            return s


def make_handler(state: TimeSwapWebState):
    class TimeSwapHandler(BaseHTTPRequestHandler):
        server_version = "TimeSwapHTTP/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Suppress default stdout request logs to avoid accidental token/path leakage
            return

        def _send_security_headers(self) -> None:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.send_header("Cache-Control", "no-store")
            if state.use_tls:
                self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")

        def _send_json(self, code: int, payload: dict, extra_headers: Optional[Dict[str, str]] = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self, max_bytes: int = 2 * 1024 * 1024) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > max_bytes:
                raise ValueError("Invalid Content-Length")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object")
            # Reject any attempt to send private key material to the server
            for forbidden in ("private_key", "ed25519_seed_b64", "x25519_secret_b64", "mlkem768_dk_b64"):
                if forbidden in data:
                    raise ValueError("Server refuses private key material; keep private keys client-side")
            return data

        def _current_session(self) -> Optional[dict]:
            raw_cookie = self.headers.get("Cookie", "")
            c = cookies.SimpleCookie()
            c.load(raw_cookie)
            morsel = c.get("ts_session")
            return state.get_session(morsel.value if morsel else None)

        def _require_auth_and_csrf(self) -> Optional[dict]:
            sess = self._current_session()
            if not sess:
                self._send_json(401, {"ok": False, "error": "Authentication required"})
                return None
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, sess["csrf"]):
                self._send_json(403, {"ok": False, "error": "Invalid or missing CSRF token"})
                return None
            return sess

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                self._serve_static("index.html", "text/html; charset=utf-8")
                return
            if path == "/styles.css":
                self._serve_static("styles.css", "text/css; charset=utf-8")
                return
            if path == "/app.js":
                self._serve_static("app.js", "application/javascript; charset=utf-8")
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "service": "time-swap-web", "tls": state.use_tls})
                return

            sess = self._current_session()
            if not sess:
                self._send_json(401, {"ok": False, "error": "Authentication required"})
                return

            uname = sess["username"]
            if path == "/api/session":
                self._send_json(200, {"ok": True, "username": uname, "csrf_token": sess["csrf"]})
                return
            if path == "/api/dashboard":
                with state.lock:
                    keys = [dict(r) for r in state.conn.execute("SELECT key_id, fingerprint, created_at FROM public_keys WHERE username = ?", (uname,))]
                    devices = [dict(r) for r in state.conn.execute("SELECT device_name, platform, last_seen FROM devices WHERE username = ?", (uname,))]
                    containers = [dict(r) for r in state.conn.execute("SELECT container_id, filename, active_key_version, cipher, kem_mode, integrity_valid, signature_status, recovery_status, updated_at FROM containers WHERE username = ?", (uname,))]
                    audits = [dict(r) for r in state.conn.execute("SELECT timestamp, actor, action, detail_json FROM audit_logs WHERE actor = ? ORDER BY id DESC LIMIT 50", (uname,))]
                self._send_json(200, {
                    "ok": True,
                    "username": html.escape(uname),
                    "public_keys": keys,
                    "devices": devices,
                    "containers": containers,
                    "quarantined": state.identity_registry.quarantined,
                    "audit_logs": audits,
                })
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            client_ip = self.client_address[0]

            if path == "/api/auth/register":
                ok, retry = state.check_rate_limit(f"reg:{client_ip}", max_requests=10, window_secs=60)
                if not ok:
                    self._send_json(429, {"ok": False, "error": "Rate limit exceeded", "retry_after": retry})
                    return
                try:
                    body = self._read_json_body()
                    state.register_account(body["username"], body["password"])
                    self._send_json(201, {"ok": True})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/auth/login":
                try:
                    body = self._read_json_body()
                    uname = str(body.get("username", ""))
                    ok, retry = state.check_rate_limit(f"login:{client_ip}:{uname}", max_requests=5, window_secs=60)
                    if not ok:
                        state.log_audit(uname or "anonymous", "login_rate_limited", {"ip": client_ip})
                        self._send_json(429, {"ok": False, "error": "Too many login attempts", "retry_after": retry})
                        return
                    sess = state.authenticate(uname, str(body.get("password", "")))
                    if not sess:
                        state.log_audit(uname or "anonymous", "login_failed", {"ip": client_ip})
                        self._send_json(401, {"ok": False, "error": "Invalid credentials"})
                        return
                    cookie_flags = f"ts_session={sess['sid']}; HttpOnly; SameSite=Strict; Path=/"
                    if state.use_tls:
                        cookie_flags += "; Secure"
                    self._send_json(
                        200,
                        {"ok": True, "username": uname, "csrf_token": sess["csrf"]},
                        extra_headers={"Set-Cookie": cookie_flags},
                    )
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            sess = self._require_auth_and_csrf()
            if not sess:
                return
            uname = sess["username"]

            if path == "/api/auth/logout":
                with state.lock:
                    state.sessions.pop(sess["sid"], None)
                self._send_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": "ts_session=deleted; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"},
                )
                return

            if path == "/api/keys":
                try:
                    body = self._read_json_body()
                    bundle = PublicKeyBundle.from_dict(body["public_key"])
                    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    with state.lock:
                        state.conn.execute(
                            "INSERT OR REPLACE INTO public_keys (username, key_id, fingerprint, bundle_json, created_at) VALUES (?, ?, ?, ?, ?)",
                            (uname, html.escape(bundle.key_id), bundle.fingerprint, json.dumps(bundle.to_dict()), ts),
                        )
                        state.conn.commit()
                        state.identity_registry.trust_public_key(bundle)
                    state.log_audit(uname, "public_key_registered", {"fingerprint": bundle.fingerprint})
                    self._send_json(201, {"ok": True, "fingerprint": bundle.fingerprint})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/devices":
                try:
                    body = self._read_json_body()
                    dname = html.escape(str(body["device_name"])[:64])
                    plat = html.escape(str(body["platform"])[:32])
                    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    with state.lock:
                        state.conn.execute(
                            "INSERT INTO devices (username, device_name, platform, last_seen) VALUES (?, ?, ?, ?)",
                            (uname, dname, plat, ts),
                        )
                        state.conn.commit()
                    state.log_audit(uname, "device_registered", {"device_name": dname, "platform": plat})
                    self._send_json(201, {"ok": True})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/containers/inspect":
                try:
                    body = self._read_json_body(max_bytes=16 * 1024 * 1024)
                    raw_b64 = body["container_b64"]
                    raw_bytes = base64.b64decode(raw_b64)
                    trusted_pub = (
                        PublicKeyBundle.from_dict(body["trusted_public_key"])
                        if body.get("trusted_public_key")
                        else None
                    )
                    with tempfile.NamedTemporaryFile(suffix=".CTgraph") as tf:
                        tf.write(raw_bytes)
                        tf.flush()
                        rep = inspect_container(tf.name, trusted_pub)

                    m = rep["manifest"]
                    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    with state.lock:
                        state.conn.execute(
                            """INSERT OR REPLACE INTO containers
                            (container_id, username, filename, active_key_version, cipher, kem_mode, integrity_valid, signature_status, recovery_status, manifest_json, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                m["container_id"],
                                uname,
                                html.escape(str(body.get("filename", "uploaded.CTgraph"))[:128]),
                                int(m["active_key_version"]),
                                str(m["cipher"]),
                                str(m["kem_mode"]),
                                1 if rep["integrity_valid"] else 0,
                                str(rep["signature_status"]),
                                "ready" if rep["integrity_valid"] else "repair-needed",
                                json.dumps(m),
                                ts,
                            ),
                        )
                        state.conn.commit()
                    state.log_audit(uname, "container_inspected", {"container_id": m["container_id"], "integrity_valid": rep["integrity_valid"]})
                    self._send_json(200, {"ok": True, "report": rep})
                except (CtgraphError, Exception) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if path == "/api/containers/verify-authenticity":
                try:
                    body = self._read_json_body(max_bytes=16 * 1024 * 1024)
                    raw_bytes = base64.b64decode(body["container_b64"])
                    trusted = (
                        [PublicKeyBundle.from_dict(body["trusted_public_key"])]
                        if body.get("trusted_public_key")
                        else None
                    )
                    register_if_genuine = bool(body.get("register_if_genuine", False))
                    with tempfile.NamedTemporaryFile(suffix=".CTgraph") as tf:
                        tf.write(raw_bytes)
                        tf.flush()
                        with state.lock:
                            auth_rep = verify_container_authenticity(
                                tf.name,
                                registry=state.identity_registry,
                                trusted_public_keys=trusted,
                                quarantine_dir=state.quarantine_dir,
                            )
                            if auth_rep.authentic and register_if_genuine:
                                manifest = inspect_container(tf.name)["manifest"]
                                state.identity_registry.register_genuine_container(
                                    tf.name, auth_rep, manifest["updated_at"]
                                )
                    state.log_audit(
                        uname,
                        "anti_clone_verification",
                        {
                            "container_id": auth_rep.container_id,
                            "authentic": auth_rep.authentic,
                            "classification": auth_rep.classification.value,
                            "rollback_detected": auth_rep.rollback_detected,
                            "quarantined": auth_rep.quarantined,
                        },
                    )
                    self._send_json(200, {"ok": True, "authenticity": auth_rep.to_dict()})
                except (CtgraphError, Exception) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_PUT(self) -> None:
            path = urlparse(self.path).path
            if path.startswith("/api/containers/") and path.endswith("/chunks"):
                sess = self._require_auth_and_csrf()
                if not sess:
                    return
                parts = path.strip("/").split("/")
                if len(parts) != 4 or not CONTAINER_ID_RE.match(parts[2]):
                    self._send_json(400, {"ok": False, "error": "Invalid container id"})
                    return
                cid = parts[2]
                chunk_path = self.headers.get("X-Chunk-Path", "")
                expected_sha = self.headers.get("X-Chunk-Sha256", "")
                if not re.match(r"^encrypted_data/file_\d{4,}/chunk_\d{6,}\.bin$", chunk_path):
                    self._send_json(400, {"ok": False, "error": "Invalid chunk path"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 16 * 1024 * 1024:
                    self._send_json(400, {"ok": False, "error": "Invalid chunk length"})
                    return
                data = self.rfile.read(length)
                actual_sha = hashlib.sha256(data).hexdigest()
                if expected_sha and not hmac.compare_digest(actual_sha, expected_sha):
                    self._send_json(400, {"ok": False, "error": "Chunk SHA-256 mismatch"})
                    return
                dest = state.storage_dir / cid / chunk_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                state.log_audit(sess["username"], "chunk_synced", {"container_id": cid, "chunk_path": chunk_path, "sha256": actual_sha})
                self._send_json(200, {"ok": True, "sha256": actual_sha})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def _serve_static(self, filename: str, content_type: str) -> None:
            p = (STATIC_DIR / filename).resolve()
            if not p.is_file() or STATIC_DIR.resolve() not in p.parents:
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            data = p.read_bytes()
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return TimeSwapHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8443,
    db_path: str | Path = "./data/timeswap_web.db",
    storage_dir: str | Path = "./data/chunks",
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, TimeSwapWebState]:
    use_tls = bool(cert_file and key_file)
    state = TimeSwapWebState(db_path=db_path, storage_dir=storage_dir, use_tls=use_tls)
    srv = ThreadingHTTPServer((host, port), make_handler(state))
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv, state


if __name__ == "__main__":
    port = int(os.environ.get("TIMESWAP_PORT", "8080"))
    server, _ = create_server(host="0.0.0.0", port=port)
    print(f"TIME-SWAP Web Dashboard listening on http://0.0.0.0:{port}")
    server.serve_forever()
