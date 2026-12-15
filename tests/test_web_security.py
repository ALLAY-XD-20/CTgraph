"""Web dashboard security integration tests (CSP, CSRF, rate limit, secret redaction, public-only)."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "apps" / "web"))

from server import create_server
from timeswap_ctgraph.container import create_container
from timeswap_ctgraph.openssl_backend import generate_identity_keypair


class TestWebDashboardSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.srv, self.state = create_server(
            host="127.0.0.1",
            port=0,
            db_path=d / "web.db",
            storage_dir=d / "chunks",
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _req(self, path: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            with err:
                return err.code, dict(err.headers), json.loads(err.read().decode("utf-8"))

    def test_security_headers_csrf_rate_limit_and_no_private_keys(self) -> None:
        # 1. Security headers on index
        with urllib.request.urlopen(f"{self.base}/") as resp:
            hdrs = dict(resp.headers)
            self.assertIn("default-src 'self'", hdrs["Content-Security-Policy"])
            self.assertEqual(hdrs["X-Frame-Options"], "DENY")
            self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")

        # 2. Register & login
        st, _, _ = self._req("/api/auth/register", "POST", {"username": "alice_sec", "password": "VeryStrongPassword123!"})
        self.assertEqual(st, 201)
        st, hdrs, data = self._req("/api/auth/login", "POST", {"username": "alice_sec", "password": "VeryStrongPassword123!"})
        self.assertEqual(st, 200)
        cookie_val = hdrs["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", hdrs["Set-Cookie"])
        self.assertIn("SameSite=Strict", hdrs["Set-Cookie"])
        csrf = data["csrf_token"]

        # 3. CSRF protection rejects missing/bad token
        pub, priv = generate_identity_keypair("web-alice", include_rsa4096=False)
        st_no_csrf, _, _ = self._req("/api/keys", "POST", {"public_key": pub.to_dict()}, {"Cookie": cookie_val})
        self.assertEqual(st_no_csrf, 403)

        # 4. Server rejects private key material
        st_priv, _, err_priv = self._req(
            "/api/keys",
            "POST",
            {"private_key": priv.to_dict()},
            {"Cookie": cookie_val, "X-CSRF-Token": csrf},
        )
        self.assertEqual(st_priv, 400)
        self.assertIn("private key", err_priv["error"].lower())

        # 5. Valid public key registration & container inspection
        st_key, _, _ = self._req(
            "/api/keys",
            "POST",
            {"public_key": pub.to_dict()},
            {"Cookie": cookie_val, "X-CSRF-Token": csrf},
        )
        self.assertEqual(st_key, 201)

        src = Path(self.tmp.name) / "note.txt"
        src.write_bytes(b"Encrypted on client")
        ctg = Path(self.tmp.name) / "web.CTgraph"
        create_container(ctg, [("note.txt", src)], pub, priv)
        st_ins, _, rep = self._req(
            "/api/containers/inspect",
            "POST",
            {
                "filename": "web.CTgraph",
                "container_b64": base64.b64encode(ctg.read_bytes()).decode("ascii"),
                "trusted_public_key": pub.to_dict(),
            },
            {"Cookie": cookie_val, "X-CSRF-Token": csrf},
        )
        self.assertEqual(st_ins, 200)
        self.assertTrue(rep["report"]["integrity_valid"])
        self.assertEqual(rep["report"]["signature_status"], "verified")

        # 6. Rate limiting on repeated failed logins
        for _ in range(5):
            self._req("/api/auth/login", "POST", {"username": "alice_sec", "password": "wrongpassword"})
        st_rl, _, _ = self._req("/api/auth/login", "POST", {"username": "alice_sec", "password": "wrongpassword"})
        self.assertEqual(st_rl, 429)


if __name__ == "__main__":
    unittest.main()
