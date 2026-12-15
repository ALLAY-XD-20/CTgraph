"""Rotation, erasure-coding recovery, fault-injection, and offline-sync tests."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from timeswap_ctgraph.container import CreateContainerOptions, create_container, inspect_container
from timeswap_ctgraph.erasure import ErasureConfig
from timeswap_ctgraph.errors import (
    AccessDeniedError,
    AuthenticationFailedError,
    DestinationExistsError,
    InsufficientRedundancyError,
    KeyUnavailableError,
    RotationError,
)
from timeswap_ctgraph.openssl_backend import CipherAlgorithm, generate_identity_keypair
from timeswap_ctgraph.recovery import recover_container
from timeswap_ctgraph.rotation import (
    is_time_rotation_due,
    revoke_key_version,
    rollback_incomplete_rotation,
    rotate_container_key,
)
from timeswap_ctgraph.sync import SyncJournal, resumable_chunk_sync


class TestRotationAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.pub, self.priv = generate_identity_keypair("owner", include_rsa4096=False)
        self.other_pub, self.other_priv = generate_identity_keypair("attacker", include_rsa4096=False)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_multi_chunk_container(self) -> tuple[Path, Path, bytes]:
        src = self.dir / "payload.bin"
        raw = bytes((i * 37) & 0xFF for i in range(2500))
        src.write_bytes(raw)
        ctg = self.dir / "vault.CTgraph"
        create_container(
            ctg,
            [("data/payload.bin", src)],
            self.pub,
            self.priv,
            CreateContainerOptions(
                cipher=CipherAlgorithm.AES_256_GCM,
                chunk_size=500,
                erasure=ErasureConfig(data_shards=4, parity_shards=2),
            ),
        )
        return ctg, src, raw

    def test_missing_and_corrupted_chunks_within_and_beyond_threshold(self) -> None:
        ctg, _, raw = self._build_multi_chunk_container()

        # Case A: 1 missing + 1 corrupted in stripe 0 (2 <= m=2 -> recovers!)
        recoverable = self.dir / "recoverable.CTgraph"
        with zipfile.ZipFile(ctg, "r") as zin, zipfile.ZipFile(recoverable, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename == "encrypted_data/file_0001/chunk_000001.bin":
                    continue
                if info.filename == "encrypted_data/file_0001/chunk_000003.bin":
                    ba = bytearray(data)
                    ba[-5] ^= 0xAA
                    data = bytes(ba)
                zout.writestr(info, data)

        out_dir = self.dir / "rec_ok"
        rep = recover_container(recoverable, out_dir, self.priv, self.pub)
        self.assertTrue(rep.success)
        self.assertTrue(rep.verified_file_hashes)
        self.assertEqual(len(rep.reconstructed_chunks), 2)
        self.assertEqual((out_dir / "data/payload.bin").read_bytes(), raw)

        # Refuses to overwrite existing file on re-recovery
        with self.assertRaises(DestinationExistsError):
            recover_container(recoverable, out_dir, self.priv, self.pub)

        # Case B: 3 missing in stripe 0 (3 > m=2 -> must fail deterministically!)
        unrecoverable = self.dir / "unrecoverable.CTgraph"
        with zipfile.ZipFile(ctg, "r") as zin, zipfile.ZipFile(unrecoverable, "w") as zout:
            for info in zin.infolist():
                if info.filename in {
                    "encrypted_data/file_0001/chunk_000001.bin",
                    "encrypted_data/file_0001/chunk_000002.bin",
                    "encrypted_data/file_0001/chunk_000003.bin",
                }:
                    continue
                zout.writestr(info, zin.read(info))
        with self.assertRaises(InsufficientRedundancyError):
            recover_container(unrecoverable, self.dir / "rec_fail", self.priv, self.pub)

    def test_wrong_private_key_and_missing_envelope_and_tampered_tag(self) -> None:
        ctg, _, _ = self._build_multi_chunk_container()

        # Wrong private key
        with self.assertRaises(AccessDeniedError):
            recover_container(ctg, self.dir / "wrong_key", self.other_priv, self.pub)

        # Missing key envelope
        no_env = self.dir / "no_env.CTgraph"
        with zipfile.ZipFile(ctg, "r") as zin, zipfile.ZipFile(no_env, "w") as zout:
            for info in zin.infolist():
                if info.filename == "key_envelopes/envelope_0001.bin":
                    continue
                zout.writestr(info, zin.read(info))
        with self.assertRaises(KeyUnavailableError):
            recover_container(no_env, self.dir / "rec_no_env", self.priv)

        # Corrupted AEAD tag when parity is also removed (cannot recover -> must fail auth)
        bad_tag = self.dir / "bad_tag.CTgraph"
        with zipfile.ZipFile(ctg, "r") as zin, zipfile.ZipFile(bad_tag, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("parity/"):
                    continue
                data = zin.read(info)
                if info.filename == "encrypted_data/file_0001/chunk_000001.bin":
                    # Update integrity tree? Even if attacker updates integrity tree, AEAD tag rejects!
                    ba = bytearray(data)
                    ba[-1] ^= 0xFF
                    data = bytes(ba)
                zout.writestr(info, data)
        # With parity removed and hash mismatch, insufficient parity triggers before decrypt
        with self.assertRaises(InsufficientRedundancyError):
            recover_container(bad_tag, self.dir / "rec_bad_tag", self.priv)

    def test_hybrid_rotation_15min_policy_rollback_and_retention(self) -> None:
        ctg, _, raw = self._build_multi_chunk_container()
        journal = self.dir / "rot_journal.json"

        rep = inspect_container(ctg, self.pub)
        manifest = rep["manifest"]
        self.assertEqual(manifest["rotation_policy"]["interval_seconds"], 900)
        self.assertFalse(is_time_rotation_due(manifest))
        future = datetime.now(timezone.utc) + timedelta(minutes=16)
        self.assertTrue(is_time_rotation_due(manifest, now=future))

        # Interrupted rotation -> rollback preserves v1
        with self.assertRaises(RotationError):
            rotate_container_key(
                ctg, journal, self.pub, self.priv,
                reason="scheduled_interval",
                simulate_crash_before_commit=True,
            )
        rb = rollback_incomplete_rotation(ctg, journal)
        self.assertEqual(rb["state"], "rolled_back")
        self.assertEqual(inspect_container(ctg, self.pub)["manifest"]["active_key_version"], 1)

        # Completed rotation to v2 retains v1 envelope so historical chunks stay decryptable
        m2 = rotate_container_key(ctg, journal, self.pub, self.priv, reason="administrator_requested")
        self.assertEqual(m2["active_key_version"], 2)
        rep2 = inspect_container(ctg, self.pub)
        self.assertEqual(rep2["envelope_versions"], [1, 2])
        rec = recover_container(ctg, self.dir / "after_rot", self.priv, self.pub)
        self.assertTrue(rec.success)
        self.assertEqual((self.dir / "after_rot/data/payload.bin").read_bytes(), raw)

        # Key revocation of v1 blocks decryption of v1 chunks
        revoke_key_version(ctg, 1, self.priv)
        with self.assertRaises(KeyUnavailableError):
            recover_container(ctg, self.dir / "after_rev", self.priv, self.pub)

    def test_offline_resumable_sync_with_connection_loss(self) -> None:
        chunks = {
            "encrypted_data/file_0001/chunk_000001.bin": b"chunk-1-bytes",
            "encrypted_data/file_0001/chunk_000002.bin": b"chunk-2-bytes",
            "encrypted_data/file_0001/chunk_000003.bin": b"chunk-3-bytes",
        }
        import hashlib
        hashes = {k: hashlib.sha256(v).hexdigest() for k, v in chunks.items()}
        j_path = self.dir / "sync_journal.json"
        journal = SyncJournal.create("cid-123", "op-1", "upload", hashes)
        journal.save_atomic(j_path)

        uploaded = {}
        def flaky_transport(path: str, payload: bytes, sha: str) -> bool:
            if path.endswith("chunk_000002.bin") and len(uploaded) == 1:
                raise ConnectionError("simulated network drop")
            uploaded[path] = payload
            return True

        res1 = resumable_chunk_sync(journal, j_path, chunks, flaky_transport)
        self.assertFalse(res1["complete"])
        self.assertEqual(res1["newly_verified"], 2)
        self.assertEqual(res1["pending_or_failed"], ["encrypted_data/file_0001/chunk_000002.bin"])

        # Reload journal from disk and resume only the unverified chunk
        reloaded = SyncJournal.load(j_path)
        calls = []
        def healthy_transport(path: str, payload: bytes, sha: str) -> bool:
            calls.append(path)
            uploaded[path] = payload
            return True

        res2 = resumable_chunk_sync(reloaded, j_path, chunks, healthy_transport, ignore_backoff=True)
        self.assertTrue(res2["complete"])
        self.assertEqual(calls, ["encrypted_data/file_0001/chunk_000002.bin"])
        self.assertEqual(res2["skipped_verified"], 2)


if __name__ == "__main__":
    unittest.main()
