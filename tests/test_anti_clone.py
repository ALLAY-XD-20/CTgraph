"""Comprehensive tests for Section 16: Anti-Clone and Container Authenticity Protection."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "apps" / "web"))

from server import create_server
from timeswap_ctgraph.anti_clone import (
    AuthenticityClassification,
    ContainerIdentityRegistry,
    verify_container_authenticity,
)
from timeswap_ctgraph.container import CreateContainerOptions, create_container, inspect_container
from timeswap_ctgraph.errors import (
    AccessDeniedError,
    AuthenticityError,
    QuarantinedContainerError,
    RollbackDetectedError,
)
from timeswap_ctgraph.openssl_backend import CipherAlgorithm, generate_identity_keypair
from timeswap_ctgraph.recovery import recover_container
from timeswap_ctgraph.rotation import rotate_container_key


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestAntiCloneProtection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.owner_pub, self.owner_priv = generate_identity_keypair("owner", include_rsa4096=False)
        self.attacker_pub, self.attacker_priv = generate_identity_keypair("attacker", include_rsa4096=False)
        self.qdir = self.dir / "quarantine"
        self.reg = ContainerIdentityRegistry(self.dir / "registry.json")
        self.reg.trust_public_key(self.owner_pub)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_genuine(self, name: str = "genuine_vault.CTgraph") -> tuple[Path, bytes]:
        src = self.dir / "secret.txt"
        payload = b"ANTI-CLONE-SENSITIVE-PAYLOAD-" * 40
        src.write_bytes(payload)
        ctg = self.dir / name
        m = create_container(
            ctg,
            [("docs/secret.txt", src)],
            self.owner_pub,
            self.owner_priv,
            CreateContainerOptions(cipher=CipherAlgorithm.AES_256_GCM, chunk_size=300),
        )
        rep = verify_container_authenticity(ctg, registry=self.reg)
        self.assertTrue(rep.authentic)
        self.assertEqual(rep.classification, AuthenticityClassification.GENUINE_ORIGINAL)
        self.reg.register_genuine_container(ctg, rep, m["updated_at"])
        return ctg, payload

    def test_distinguish_genuine_bit_for_bit_copy_unauthorized_and_counterfeit(self) -> None:
        genuine, payload = self._create_genuine("genuine_vault.CTgraph")

        # 1. Bit-for-bit copy of genuine container at a different path
        bit_copy = self.dir / "copy_of_genuine.CTgraph"
        shutil.copyfile(genuine, bit_copy)
        rep_copy = verify_container_authenticity(bit_copy, registry=self.reg)
        self.assertTrue(rep_copy.authentic)
        self.assertEqual(rep_copy.classification, AuthenticityClassification.BIT_FOR_BIT_COPY_OF_GENUINE)
        # Private key still required even for bit-for-bit genuine copy
        with self.assertRaises(AccessDeniedError):
            recover_container(bit_copy, self.dir / "out_no_priv", private_key=None, trusted_signer_public=self.owner_pub, registry=self.reg)
        # With private key, bit-for-bit genuine copy recovers cleanly
        rec_ok = recover_container(bit_copy, self.dir / "out_copy_ok", private_key=self.owner_priv, trusted_signer_public=self.owner_pub, registry=self.reg)
        self.assertTrue(rec_ok.success)
        self.assertEqual((self.dir / "out_copy_ok/docs/secret.txt").read_bytes(), payload)

        # 2. Unauthorized copy (re-created by untrusted key, even with identical filename in another folder!)
        unauth_dir = self.dir / "spoofed_folder"
        unauth_dir.mkdir()
        unauth_same_name = unauth_dir / "genuine_vault.CTgraph"  # identical filename!
        src = self.dir / "secret.txt"
        create_container(unauth_same_name, [("docs/secret.txt", src)], self.attacker_pub, self.attacker_priv)
        before_hash = _sha256_file(unauth_same_name)
        rep_unauth = verify_container_authenticity(unauth_same_name, registry=self.reg, quarantine_dir=self.qdir)
        self.assertFalse(rep_unauth.authentic)
        self.assertTrue(rep_unauth.quarantined)
        self.assertEqual(rep_unauth.classification, AuthenticityClassification.UNAUTHORIZED_COPY)
        # Failed verification/quarantine never modifies the original container
        self.assertEqual(_sha256_file(unauth_same_name), before_hash)

        # Filename similarity must NEVER authorize recovery
        with self.assertRaises(QuarantinedContainerError):
            recover_container(
                unauth_same_name,
                self.dir / "out_unauth",
                private_key=self.owner_priv,
                trusted_signer_public=self.owner_pub,
                registry=self.reg,
                quarantine_dir=self.qdir,
            )
        self.assertEqual(_sha256_file(unauth_same_name), before_hash)

    def test_detect_modified_manifest_invalid_sig_bad_envelope_and_corrupted_chunk(self) -> None:
        genuine, _ = self._create_genuine("original.CTgraph")

        # A. Modified manifest
        mod_manifest = self.dir / "mod_manifest.CTgraph"
        with zipfile.ZipFile(genuine, "r") as zin, zipfile.ZipFile(mod_manifest, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename == "manifest.json":
                    m = json.loads(data.decode("utf-8"))
                    m["chunk_size"] = 999999
                    data = json.dumps(m, indent=2, sort_keys=True).encode("utf-8")
                zout.writestr(info, data)
        rep_m = verify_container_authenticity(mod_manifest, registry=self.reg, quarantine_dir=self.qdir)
        self.assertFalse(rep_m.authentic)
        self.assertFalse(rep_m.signature_valid)
        self.assertEqual(rep_m.classification, AuthenticityClassification.MODIFIED_COUNTERFEIT)

        # B. Invalid signature bytes
        bad_sig = self.dir / "bad_sig.CTgraph"
        with zipfile.ZipFile(genuine, "r") as zin, zipfile.ZipFile(bad_sig, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename == "signatures/manifest.sig":
                    s = json.loads(data.decode("utf-8"))
                    s["signature_hex"] = "00" * 64
                    data = json.dumps(s).encode("utf-8")
                zout.writestr(info, data)
        rep_s = verify_container_authenticity(bad_sig, registry=self.reg, quarantine_dir=self.qdir)
        self.assertFalse(rep_s.authentic)
        self.assertFalse(rep_s.signature_valid)
        self.assertEqual(rep_s.classification, AuthenticityClassification.MODIFIED_COUNTERFEIT)

        # C. Incorrect key envelope (recipient fingerprint mismatch)
        bad_env = self.dir / "bad_env.CTgraph"
        with zipfile.ZipFile(genuine, "r") as zin, zipfile.ZipFile(bad_env, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename == "key_envelopes/envelope_0001.bin":
                    env = json.loads(data.decode("utf-8"))
                    env["recipient_fingerprint"] = self.attacker_pub.fingerprint
                    data = json.dumps(env).encode("utf-8")
                zout.writestr(info, data)
        rep_e = verify_container_authenticity(bad_env, registry=self.reg, quarantine_dir=self.qdir)
        self.assertFalse(rep_e.authentic)
        self.assertFalse(rep_e.key_envelopes_valid)
        self.assertEqual(rep_e.classification, AuthenticityClassification.MODIFIED_COUNTERFEIT)

        # D. Corrupted chunk detected before accepting container
        bad_chunk = self.dir / "bad_chunk.CTgraph"
        with zipfile.ZipFile(genuine, "r") as zin, zipfile.ZipFile(bad_chunk, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename == "encrypted_data/file_0001/chunk_000001.bin":
                    ba = bytearray(data)
                    ba[-1] ^= 0xFF
                    data = bytes(ba)
                zout.writestr(info, data)
        rep_c = verify_container_authenticity(bad_chunk, registry=self.reg, quarantine_dir=self.qdir)
        self.assertFalse(rep_c.authentic)
        self.assertFalse(rep_c.chunks_valid)
        self.assertIn("encrypted_data/file_0001/chunk_000001.bin", rep_c.corrupted_chunks)
        self.assertEqual(rep_c.classification, AuthenticityClassification.MODIFIED_COUNTERFEIT)

    def test_rollback_detection_registry_tamper_and_secret_redaction(self) -> None:
        genuine, _ = self._create_genuine("roll.CTgraph")
        old_snapshot = self.dir / "roll_v1_snapshot.CTgraph"
        shutil.copyfile(genuine, old_snapshot)

        # Rotate genuine container to v2 and update registry
        journal = self.dir / "rot_journal.json"
        m2 = rotate_container_key(genuine, journal, self.owner_pub, self.owner_priv, reason="administrator_requested")
        rep_v2 = verify_container_authenticity(genuine, registry=self.reg)
        self.assertTrue(rep_v2.authentic)
        self.reg.register_genuine_container(genuine, rep_v2, m2["updated_at"])

        # Presenting v1 snapshot after v2 is registered -> rollback detected & original unchanged
        snap_hash = _sha256_file(old_snapshot)
        with self.assertRaises(RollbackDetectedError):
            recover_container(
                old_snapshot,
                self.dir / "out_rollback",
                private_key=self.owner_priv,
                trusted_signer_public=self.owner_pub,
                registry=self.reg,
                quarantine_dir=self.qdir,
            )
        self.assertEqual(_sha256_file(old_snapshot), snap_hash)

        # Verify security events never leak secrets
        self.reg.record_event("audit_probe", {"private_key": "SECRET", "password": "PW", "plaintext": "RAW", "container_id": "x"})
        self.reg.save()
        reg_text = (self.dir / "registry.json").read_text(encoding="utf-8")
        self.assertNotIn("SECRET", reg_text)
        self.assertNotIn("PW", reg_text)
        self.assertNotIn("RAW", reg_text)
        self.assertNotIn(self.owner_priv.ed25519_seed_b64, reg_text)

        # Tampering with registry JSON directly must fail HMAC seal verification
        tampered_doc = json.loads(reg_text)
        tampered_doc["payload"]["containers"] = {}
        (self.dir / "registry.json").write_text(json.dumps(tampered_doc), encoding="utf-8")
        with self.assertRaises(AuthenticityError):
            ContainerIdentityRegistry(self.dir / "registry.json")

    def test_web_dashboard_anti_clone_endpoint(self) -> None:
        srv, _ = create_server(host="127.0.0.1", port=0, db_path=self.dir / "w.db", storage_dir=self.dir / "chunks")
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            def call(path, body=None, headers=None):
                hdrs = dict(headers or {})
                data = None
                if body is not None:
                    data = json.dumps(body).encode("utf-8")
                    hdrs["Content-Type"] = "application/json"
                req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method="POST" if body is not None else "GET")
                with urllib.request.urlopen(req) as resp:
                    return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))

            call("/api/auth/register", {"username": "anticlone_user", "password": "VeryStrongPassword123!"})
            _, hdrs, login = call("/api/auth/login", {"username": "anticlone_user", "password": "VeryStrongPassword123!"})
            cookie = hdrs["Set-Cookie"].split(";")[0]
            csrf = login["csrf_token"]
            call("/api/keys", {"public_key": self.owner_pub.to_dict()}, {"Cookie": cookie, "X-CSRF-Token": csrf})

            genuine, _ = self._create_genuine("web_genuine.CTgraph")
            _, _, res = call(
                "/api/containers/verify-authenticity",
                {
                    "container_b64": base64.b64encode(genuine.read_bytes()).decode("ascii"),
                    "register_if_genuine": True,
                },
                {"Cookie": cookie, "X-CSRF-Token": csrf},
            )
            self.assertTrue(res["authenticity"]["authentic"])
            self.assertEqual(res["authenticity"]["classification"], "genuine_original")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
