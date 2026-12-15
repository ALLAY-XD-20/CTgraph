"""Controlled 12-step authenticated recovery workflow for .CTgraph containers."""

from __future__ import annotations

import hashlib
import json
import struct
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .anti_clone import (
    AuthenticityReport,
    ContainerIdentityRegistry,
    enforce_authenticity_before_recovery,
)
from .container import (
    decode_metadata_frame,
    decrypt_chunk_frame,
    read_validated_archive,
    sanitize_relative_output_path,
)
from .erasure import ErasureConfig, decode_parity_frame, reconstruct_stripe
from .errors import (
    AccessDeniedError,
    AuthenticationFailedError,
    DestinationExistsError,
    InsufficientRedundancyError,
    IntegrityFailedError,
    KeyUnavailableError,
    MalformedContainerError,
)
from .openssl_backend import (
    PrivateKeyBundle,
    PublicKeyBundle,
    UserCodePolicy,
    unwrap_dek_with_private_key,
    verify_manifest_signature,
)


@dataclass
class RecoveryReport:
    success: bool
    container_id: str
    signature_status: str
    missing_chunks: List[str] = field(default_factory=list)
    corrupted_chunks: List[str] = field(default_factory=list)
    invalid_auth_tags: List[str] = field(default_factory=list)
    missing_keys: List[int] = field(default_factory=list)
    reconstructed_chunks: List[str] = field(default_factory=list)
    insufficient_parity_stripes: List[int] = field(default_factory=list)
    recovered_files: List[str] = field(default_factory=list)
    verified_file_hashes: bool = False
    authenticity_report: Optional[dict] = None
    error_detail: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "container_id": self.container_id,
            "signature_status": self.signature_status,
            "missing_chunks": self.missing_chunks,
            "corrupted_chunks": self.corrupted_chunks,
            "invalid_auth_tags": self.invalid_auth_tags,
            "missing_keys": self.missing_keys,
            "reconstructed_chunks": self.reconstructed_chunks,
            "insufficient_parity_stripes": self.insufficient_parity_stripes,
            "recovered_files": self.recovered_files,
            "verified_file_hashes": self.verified_file_hashes,
            "authenticity_report": self.authenticity_report,
            "error_detail": self.error_detail,
        }


def recover_container(
    container_path: str | Path,
    output_dir: str | Path,
    private_key: Optional[PrivateKeyBundle] = None,
    trusted_signer_public: Optional[PublicKeyBundle] = None,
    user_code_policy: Optional[UserCodePolicy] = None,
    account_id: Optional[str] = None,
    operation_scope: str = "recover",
    candidate_user_code: Optional[str] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    registry: Optional[ContainerIdentityRegistry] = None,
    quarantine_dir: Optional[str | Path] = None,
    expected_container_id: Optional[str] = None,
) -> RecoveryReport:
    # 0. Pre-recovery Anti-Clone & Authenticity Gate (when registry or trusted keys/quarantine provided)
    auth_report: Optional[AuthenticityReport] = None
    if registry is not None or quarantine_dir is not None or expected_container_id is not None:
        trusted_list = [trusted_signer_public] if trusted_signer_public is not None else None
        auth_report = enforce_authenticity_before_recovery(
            container_path=container_path,
            registry=registry,
            trusted_public_keys=trusted_list,
            quarantine_dir=quarantine_dir,
            expected_container_id=expected_container_id,
            allow_erasure_repair=True,
        )

    # 1. Read and validate CTgraph archive
    entries = read_validated_archive(container_path)

    # 2. Verify format, manifest, and signature
    for req in ("manifest.json", "integrity/integrity_tree.bin", "recovery/recovery_manifest.bin", "metadata.bin"):
        if req not in entries:
            raise MalformedContainerError(f"Missing {req}")

    manifest_bytes = entries["manifest.json"]
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    tree = json.loads(entries["integrity/integrity_tree.bin"].decode("utf-8"))
    rec_manifest = json.loads(entries["recovery/recovery_manifest.bin"].decode("utf-8"))

    sig_raw = entries.get("signatures/manifest.sig")
    if not sig_raw:
        sig_status = "missing"
    else:
        sig_doc = json.loads(sig_raw.decode("utf-8"))
        if sig_doc.get("algorithm") == "unsigned":
            sig_status = "unsigned"
        elif trusted_signer_public is not None:
            verify_manifest_signature(
                trusted_signer_public,
                manifest_bytes,
                manifest["integrity_root_sha256"],
                bytes.fromhex(sig_doc["signature_hex"]),
            )
            sig_status = "verified"
        else:
            sig_status = "signed-unverified-no-trusted-key"

    # 3. Check user authorization code + private key requirement
    if user_code_policy is not None:
        user_code_policy.verify(account_id or "", operation_scope, candidate_user_code or "")

    if private_key is None:
        raise AccessDeniedError(
            "Private key required for decryption; public-key-only mode cannot decrypt"
        )

    # 4. Identify available encrypted chunks & detect missing/corrupted chunks
    missing_chunks: List[str] = []
    corrupted_chunks: List[str] = []
    invalid_auth_tags: List[str] = []
    missing_keys: List[int] = []
    reconstructed_chunks: List[str] = []
    insufficient_parity_stripes: List[int] = []

    valid_chunks: Dict[str, bytes] = {}
    for stripe in rec_manifest["stripes"]:
        for c_ref in stripe["chunk_refs"]:
            if not c_ref:
                continue
            if c_ref not in entries:
                missing_chunks.append(c_ref)
                continue
            raw = entries[c_ref]
            expected_h = tree["entries"].get(c_ref)
            if expected_h and hashlib.sha256(raw).hexdigest() != expected_h:
                corrupted_chunks.append(c_ref)
                continue
            valid_chunks[c_ref] = raw

    # 5, 6, 7. Evaluate erasure-code recovery feasibility and reconstruct missing shards
    total_stripes = len(rec_manifest["stripes"])
    for s_idx, stripe in enumerate(rec_manifest["stripes"]):
        if progress_cb:
            progress_cb("erasure_check", s_idx + 1, max(total_stripes, 1))
        need = any(c and c not in valid_chunks for c in stripe["chunk_refs"])
        if not need:
            continue

        cfg = ErasureConfig(stripe["data_shards_k"], stripe["parity_shards_m"])
        shards: List[Optional[bytes]] = []
        for c_ref in stripe["chunk_refs"]:
            if not c_ref:
                shards.append(b"\x00" * stripe["shard_len"])
            else:
                shards.append(valid_chunks.get(c_ref))
        for p_ref in stripe["parity_refs"]:
            if p_ref not in entries:
                shards.append(None)
                continue
            try:
                _, _, _, _, payload = decode_parity_frame(entries[p_ref])
                shards.append(payload)
            except Exception:
                shards.append(None)

        try:
            recovered_data = reconstruct_stripe(cfg, stripe["shard_len"], shards, stripe["original_lengths"])
        except InsufficientRedundancyError:
            insufficient_parity_stripes.append(stripe["stripe_id"])
            continue

        for idx, c_ref in enumerate(stripe["chunk_refs"]):
            if c_ref and c_ref not in valid_chunks:
                cand = recovered_data[idx]
                expected_h = tree["entries"].get(c_ref)
                if expected_h and hashlib.sha256(cand).hexdigest() != expected_h:
                    corrupted_chunks.append(c_ref)
                    continue
                valid_chunks[c_ref] = cand
                reconstructed_chunks.append(c_ref)

    if insufficient_parity_stripes:
        raise InsufficientRedundancyError(
            f"Insufficient parity blocks for stripe(s): {insufficient_parity_stripes}"
        )

    # 8 & 9. Unlock historical key envelopes and decrypt with authenticated tags
    container_id_bytes = uuid.UUID(manifest["container_id"]).bytes
    unlocked_deks: Dict[int, bytes] = {}

    def unlock_version(ver: int) -> bytes:
        if ver in unlocked_deks:
            return unlocked_deks[ver]
        env_path = f"key_envelopes/envelope_{ver:04d}.bin"
        if env_path not in entries:
            missing_keys.append(ver)
            raise KeyUnavailableError(f"Key envelope {ver} missing")
        env = json.loads(entries[env_path].decode("utf-8"))
        dek = unwrap_dek_with_private_key(env, private_key, container_id_bytes)
        unlocked_deks[ver] = dek
        return dek

    meta_raw = entries["metadata.bin"]
    if len(meta_raw) < 10:
        raise MalformedContainerError("Truncated metadata.bin")
    meta_ver = struct.unpack(">I", meta_raw[6:10])[0]
    meta_dek = unlock_version(meta_ver)
    _, catalog = decode_metadata_frame(container_id_bytes, meta_dek, meta_raw)

    decrypted_files: Dict[int, bytes] = {}
    total_files = len(catalog["files"])
    for f_idx, fmeta in enumerate(catalog["files"]):
        if progress_cb:
            progress_cb("decrypt", f_idx + 1, max(total_files, 1))
        buf = bytearray()
        for c_idx in range(1, int(fmeta["chunk_count"]) + 1):
            c_name = f"encrypted_data/file_{fmeta['file_id']:04d}/chunk_{c_idx:06d}.bin"
            raw_chunk = valid_chunks.get(c_name)
            if raw_chunk is None:
                raise IntegrityFailedError(f"Missing chunk {c_name}")
            chunk_ver = struct.unpack(">I", raw_chunk[6:10])[0]
            dek = unlock_version(chunk_ver)
            try:
                buf.extend(decrypt_chunk_frame(container_id_bytes, dek, raw_chunk))
            except AuthenticationFailedError:
                invalid_auth_tags.append(c_name)
                raise
        decrypted_files[int(fmeta["file_id"])] = bytes(buf)

    # 10 & 11. Reconstruct directory tree non-destructively and verify final file hashes
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    staged: List[tuple[Path, bytes, str]] = []
    for fmeta in catalog["files"]:
        pt = decrypted_files[int(fmeta["file_id"])]
        actual_hash = hashlib.sha256(pt).hexdigest()
        if actual_hash != fmeta["sha256_hex"]:
            raise IntegrityFailedError(
                f"Final SHA-256 mismatch for {fmeta['relative_path']}: expected {fmeta['sha256_hex']}, got {actual_hash}"
            )
        rel = sanitize_relative_output_path(fmeta["relative_path"])
        dest = out_root / rel
        if dest.exists():
            raise DestinationExistsError(f"Refusing to overwrite existing file: {dest}")
        staged.append((dest, pt, rel.as_posix()))

    recovered_files: List[str] = []
    for dest, pt, rel_str in staged:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(pt)
        recovered_files.append(rel_str)

    # 12. Emit recovery report
    return RecoveryReport(
        success=True,
        container_id=manifest["container_id"],
        signature_status=sig_status,
        missing_chunks=missing_chunks,
        corrupted_chunks=corrupted_chunks,
        invalid_auth_tags=invalid_auth_tags,
        missing_keys=missing_keys,
        reconstructed_chunks=reconstructed_chunks,
        insufficient_parity_stripes=insufficient_parity_stripes,
        recovered_files=recovered_files,
        verified_file_hashes=True,
        authenticity_report=auth_report.to_dict() if auth_report else None,
    )
