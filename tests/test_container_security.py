"""Container security tests: ZIP Slip, malformed archives, fuzzing, privacy, and access control."""

from __future__ import annotations

import os
import random
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from timeswap_ctgraph.container import (
    CTGRAPH_MIMETYPE,
    CreateContainerOptions,
    create_container,
    inspect_container,
    validate_archive_entry_path,
)
from timeswap_ctgraph.errors import (
    AccessDeniedError,
    MalformedContainerError,
    RateLimitedError,
    UnsafeArchivePathError,
    UserCodeRejectedError,
)
from timeswap_ctgraph.openssl_backend import UserCodePolicy, generate_identity_keypair
from timeswap_ctgraph.recovery import recover_container


class TestContainerSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.pub, self.priv = generate_identity_keypair("sec-owner", include_rsa4096=False)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_zip_slip_and_path_allowlist_fuzzing(self) -> None:
        malicious_paths = [
            "../evil.txt",
            "../../etc/passwd",
            "/etc/shadow",
            "encrypted_data/file_0001/../../pwn",
            "encrypted_data\\file_0001\\chunk_000001.bin",
            "C:\\Windows\\System32\\cmd.exe",
            "manifest.json\x00.txt",
            "arbitrary/unexpected.exe",
        ]
        for bad in malicious_paths:
            with self.assertRaises(UnsafeArchivePathError):
                validate_archive_entry_path(bad)

            ctg = self.dir / "evil.CTgraph"
            with zipfile.ZipFile(ctg, "w") as zf:
                zf.writestr("mimetype", CTGRAPH_MIMETYPE.encode("ascii"), compress_type=zipfile.ZIP_STORED)
                zf.writestr(bad, b"malicious")
            with self.assertRaises((UnsafeArchivePathError, MalformedContainerError)):
                inspect_container(ctg)

    def test_symlink_and_duplicate_and_mimetype_validation(self) -> None:
        # Symlink entry inside ZIP
        sym_ctg = self.dir / "symlink.CTgraph"
        with zipfile.ZipFile(sym_ctg, "w") as zf:
            zf.writestr("mimetype", CTGRAPH_MIMETYPE.encode("ascii"), compress_type=zipfile.ZIP_STORED)
            zi = zipfile.ZipInfo("manifest.json")
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"/etc/passwd")
        with self.assertRaises(UnsafeArchivePathError):
            inspect_container(sym_ctg)

        # Wrong first entry
        wrong_first = self.dir / "bad_order.CTgraph"
        with zipfile.ZipFile(wrong_first, "w") as zf:
            zf.writestr("manifest.json", b"{}")
            zf.writestr("mimetype", CTGRAPH_MIMETYPE.encode("ascii"), compress_type=zipfile.ZIP_STORED)
        with self.assertRaises(MalformedContainerError):
            inspect_container(wrong_first)

        # Random malformed bytes fuzz test
        rng = random.Random(42)
        for i in range(25):
            fuzzed = self.dir / f"fuzz_{i}.CTgraph"
            fuzzed.write_bytes(bytes(rng.getrandbits(8) for _ in range(256)))
            with self.assertRaises(MalformedContainerError):
                inspect_container(fuzzed)

    def test_filename_privacy_and_public_key_only_restriction(self) -> None:
        secret_file = self.dir / "top_secret_merger_plan.docx"
        secret_file.write_bytes(b"Confidential merger details")
        ctg = self.dir / "private_meta.CTgraph"
        create_container(ctg, [("finance/2026/top_secret_merger_plan.docx", secret_file)], self.pub, self.priv)

        # Central directory must NOT expose plaintext filename or path
        with zipfile.ZipFile(ctg, "r") as zf:
            namelist = zf.namelist()
        joined = "\n".join(namelist)
        self.assertNotIn("top_secret_merger_plan", joined)
        self.assertNotIn("finance", joined)
        self.assertIn("encrypted_data/file_0001/chunk_000001.bin", namelist)

        # Public-key-only mode + valid user code MUST still refuse decryption
        policy = UserCodePolicy.create("pol-1", "acct-1", "recover", "654321", ttl_seconds=300, max_attempts=3)
        with self.assertRaises(AccessDeniedError):
            recover_container(
                ctg,
                self.dir / "out_pub_only",
                private_key=None,
                trusted_signer_public=self.pub,
                user_code_policy=policy,
                account_id="acct-1",
                operation_scope="recover",
                candidate_user_code="654321",
            )

    def test_user_code_expiry_binding_and_rate_limit(self) -> None:
        policy = UserCodePolicy.create("pol-2", "acct-alice", "recover", "112233", ttl_seconds=300, max_attempts=2)
        with self.assertRaises(UserCodeRejectedError):
            policy.verify("acct-bob", "recover", "112233")  # wrong account binding
        with self.assertRaises(UserCodeRejectedError):
            policy.verify("acct-alice", "recover", "000000")  # wrong code attempt 1
        with self.assertRaises(UserCodeRejectedError):
            policy.verify("acct-alice", "recover", "000000")  # wrong code attempt 2 -> locks
        with self.assertRaises(RateLimitedError):
            policy.verify("acct-alice", "recover", "112233")  # locked even for valid code!

        expired = UserCodePolicy.create("pol-3", "acct-alice", "recover", "112233", ttl_seconds=-5, max_attempts=3)
        with self.assertRaises(UserCodeRejectedError):
            expired.verify("acct-alice", "recover", "112233")


if __name__ == "__main__":
    unittest.main()
