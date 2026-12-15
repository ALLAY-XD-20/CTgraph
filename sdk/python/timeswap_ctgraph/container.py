"""ZIP-compatible .CTgraph container builder, strict validator, and inspector."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import struct
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

from .erasure import ErasureConfig, encode_parity_frame, encode_parity_stripe
from .errors import MalformedContainerError, UnsafeArchivePathError
from .openssl_backend import (
    CipherAlgorithm,
    PublicKeyBundle,
    PrivateKeyBundle,
    aead_decrypt,
    aead_encrypt,
    derive_chunk_key,
    derive_metadata_key,
    sign_manifest,
    verify_manifest_signature,
    wrap_dek_for_recipient,
)

CTGRAPH_MIMETYPE = "application/vnd.timeswap.ctgraph+zip"
CTGRAPH_FORMAT_VERSION = "1.0"
_MAX_EXPANSION_RATIO = 20
_MAX_CONTROL_ENTRY_BYTES = 64 * 1024 * 1024

_ENVELOPE_RE = re.compile(r"^key_envelopes/envelope_\d{4,}\.bin$")
_CHUNK_RE = re.compile(r"^encrypted_data/file_\d{4,}/chunk_\d{6,}\.bin$")
_PARITY_RE = re.compile(r"^parity/parity_\d{6,}\.bin$")


@dataclass
class RotationPolicy:
    interval_seconds: int = 900  # 15 minutes default
    time_based_enabled: bool = True
    event_based_enabled: bool = True
    recovery_mode: str = "authenticated"
    key_versions_enabled: bool = True
    audit_records_enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "interval_seconds": self.interval_seconds,
            "time_based_enabled": self.time_based_enabled,
            "event_based_enabled": self.event_based_enabled,
            "recovery_mode": self.recovery_mode,
            "key_versions_enabled": self.key_versions_enabled,
            "audit_records_enabled": self.audit_records_enabled,
        }


@dataclass
class CreateContainerOptions:
    cipher: CipherAlgorithm = CipherAlgorithm.AES_256_GCM
    kem_mode: str = "hybrid-x25519-mlkem768"
    chunk_size: int = 1024 * 1024
    erasure: ErasureConfig = field(default_factory=ErasureConfig)
    rotation_policy: RotationPolicy = field(default_factory=RotationPolicy)
    user_code_policy_id: Optional[str] = None


def validate_archive_entry_path(name: str) -> None:
    if not name or "\x00" in name or "\\" in name or name.startswith("/") or ".." in name or ":" in name:
        raise UnsafeArchivePathError(f"Unsafe archive path rejected: {name!r}")
    allowed = (
        name in {
            "mimetype",
            "manifest.json",
            "metadata.bin",
            "public_key.bin",
            "signatures/manifest.sig",
            "recovery/recovery_manifest.bin",
            "integrity/integrity_tree.bin",
        }
        or bool(_ENVELOPE_RE.match(name))
        or bool(_CHUNK_RE.match(name))
        or bool(_PARITY_RE.match(name))
    )
    if not allowed:
        raise UnsafeArchivePathError(f"Archive path outside CTgraph allowlist: {name!r}")


def sanitize_relative_output_path(rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/") or ":" in rel_path:
        raise UnsafeArchivePathError(f"Unsafe output path rejected: {rel_path!r}")
    parts = []
    for part in PurePosixPath(rel_path).parts:
        if part in ("", "."):
            continue
        if part == ".." or part.startswith("/"):
            raise UnsafeArchivePathError(f"Traversal segment in output path: {rel_path!r}")
        parts.append(part)
    if not parts:
        raise UnsafeArchivePathError(f"Empty output path: {rel_path!r}")
    return Path(*parts)


def compute_merkle_root(entries: Dict[str, str]) -> str:
    leaves: List[bytes] = []
    for k in sorted(entries.keys()):
        v = entries[k]
        leaves.append(hashlib.sha256(b"CTGRAPH-LEAF-V1\x00" + k.encode("utf-8") + b"\x00" + v.encode("utf-8")).digest())
    if not leaves:
        leaves.append(hashlib.sha256(b"CTGRAPH-EMPTY-TREE").digest())
    while len(leaves) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(leaves), 2):
            left = leaves[i]
            right = leaves[i + 1] if i + 1 < len(leaves) else left
            nxt.append(hashlib.sha256(b"CTGRAPH-NODE-V1\x00" + left + right).digest())
        leaves = nxt
    return leaves[0].hex()


def chunk_aad(container_id_bytes: bytes, key_version: int, file_id: int, chunk_index: int, algo: CipherAlgorithm, pt_len: int) -> bytes:
    return b"CTGRAPH-CHUNK-V1\x00" + container_id_bytes + struct.pack(">IIIBI", key_version, file_id, chunk_index, int(algo), pt_len)


def metadata_aad(container_id_bytes: bytes, key_version: int, algo: CipherAlgorithm) -> bytes:
    return b"CTGRAPH-META-V1\x00" + container_id_bytes + struct.pack(">IB", key_version, int(algo))


def encode_chunk_frame(
    container_id_bytes: bytes,
    algo: CipherAlgorithm,
    dek: bytes,
    key_version: int,
    file_id: int,
    chunk_index: int,
    plaintext: bytes,
) -> bytes:
    chunk_key = derive_chunk_key(dek, key_version, file_id, chunk_index, algo)
    nonce = os.urandom(algo.nonce_len)
    aad = chunk_aad(container_id_bytes, key_version, file_id, chunk_index, algo, len(plaintext))
    ct_and_tag = aead_encrypt(algo, chunk_key, nonce, plaintext, aad)
    return (
        b"CTGK"
        + struct.pack(">BBIIIIB", 1, int(algo), key_version, file_id, chunk_index, len(plaintext), len(nonce))
        + nonce
        + ct_and_tag
    )


def parse_chunk_frame(raw: bytes) -> Tuple[CipherAlgorithm, int, int, int, int, bytes, bytes]:
    if len(raw) < 23 or raw[:4] != b"CTGK" or raw[4] != 1:
        raise MalformedContainerError("Invalid CTGK chunk frame")
    algo = CipherAlgorithm(raw[5])
    key_version, file_id, chunk_index, pt_len, nonce_len = struct.unpack(">IIIIB", raw[6:23])
    if nonce_len != algo.nonce_len or len(raw) != 23 + nonce_len + pt_len + 16:
        raise MalformedContainerError("Chunk frame length mismatch")
    nonce = raw[23 : 23 + nonce_len]
    ct_and_tag = raw[23 + nonce_len :]
    return algo, key_version, file_id, chunk_index, pt_len, nonce, ct_and_tag


def decrypt_chunk_frame(container_id_bytes: bytes, dek: bytes, raw: bytes) -> bytes:
    algo, key_version, file_id, chunk_index, pt_len, nonce, ct_and_tag = parse_chunk_frame(raw)
    chunk_key = derive_chunk_key(dek, key_version, file_id, chunk_index, algo)
    aad = chunk_aad(container_id_bytes, key_version, file_id, chunk_index, algo, pt_len)
    return aead_decrypt(algo, chunk_key, nonce, ct_and_tag, aad)


def encode_metadata_frame(container_id_bytes: bytes, algo: CipherAlgorithm, dek: bytes, key_version: int, catalog: dict) -> bytes:
    meta_key = derive_metadata_key(dek, container_id_bytes, key_version)
    nonce = os.urandom(algo.nonce_len)
    pt = json.dumps(catalog, sort_keys=True).encode("utf-8")
    aad = metadata_aad(container_id_bytes, key_version, algo)
    ct_and_tag = aead_encrypt(algo, meta_key, nonce, pt, aad)
    return b"CTGM" + struct.pack(">BBIB", 1, int(algo), key_version, len(nonce)) + nonce + ct_and_tag


def decode_metadata_frame(container_id_bytes: bytes, dek: bytes, raw: bytes) -> Tuple[int, dict]:
    if len(raw) < 27 or raw[:4] != b"CTGM" or raw[4] != 1:
        raise MalformedContainerError("Invalid CTGM metadata frame")
    algo = CipherAlgorithm(raw[5])
    key_version, nonce_len = struct.unpack(">IB", raw[6:11])
    if nonce_len != algo.nonce_len or len(raw) < 11 + nonce_len + 16:
        raise MalformedContainerError("Invalid CTGM metadata length")
    nonce = raw[11 : 11 + nonce_len]
    ct_and_tag = raw[11 + nonce_len :]
    meta_key = derive_metadata_key(dek, container_id_bytes, key_version)
    aad = metadata_aad(container_id_bytes, key_version, algo)
    pt = aead_decrypt(algo, meta_key, nonce, ct_and_tag, aad)
    return key_version, json.loads(pt.decode("utf-8"))


def create_container(
    output_path: str | Path,
    files: List[Tuple[str, str | Path]],
    recipient_public: PublicKeyBundle,
    sender_signing_key: Optional[PrivateKeyBundle] = None,
    options: Optional[CreateContainerOptions] = None,
) -> dict:
    opts = options or CreateContainerOptions()
    opts.erasure.validate()
    if opts.chunk_size <= 0:
        raise MalformedContainerError("chunk_size must be > 0")

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    container_uuid = uuid.uuid4()
    container_id_bytes = container_uuid.bytes
    key_version = 1
    dek = os.urandom(32)

    envelope = wrap_dek_for_recipient(
        dek=dek,
        recipient=recipient_public,
        container_id_bytes=container_id_bytes,
        key_version=key_version,
        previous_key_version=None,
        rotation_reason="initial",
        kem_mode=opts.kem_mode,
        user_code_policy_id=opts.user_code_policy_id,
    )

    integrity_entries: Dict[str, str] = {}
    chunk_entries: List[Tuple[str, bytes]] = []
    file_meta: List[dict] = []
    flat_chunks: List[Tuple[str, bytes]] = []

    for idx, (rel_path, disk_path) in enumerate(files):
        file_id = idx + 1
        clean_rel = sanitize_relative_output_path(rel_path)
        p = Path(disk_path)
        st = p.stat()
        file_hasher = hashlib.sha256()
        chunk_idx = 0
        total_bytes = 0

        with p.open("rb") as fh:
            while True:
                chunk = fh.read(opts.chunk_size)
                if not chunk and chunk_idx > 0:
                    break
                chunk_idx += 1
                total_bytes += len(chunk)
                file_hasher.update(chunk)
                frame = encode_chunk_frame(
                    container_id_bytes, opts.cipher, dek, key_version, file_id, chunk_idx, chunk
                )
                entry_name = f"encrypted_data/file_{file_id:04d}/chunk_{chunk_idx:06d}.bin"
                integrity_entries[entry_name] = hashlib.sha256(frame).hexdigest()
                flat_chunks.append((entry_name, frame))
                chunk_entries.append((entry_name, frame))
                if len(chunk) < opts.chunk_size:
                    break

        file_meta.append(
            {
                "file_id": file_id,
                "relative_path": clean_rel.as_posix(),
                "extension": clean_rel.suffix.lstrip("."),
                "size_bytes": total_bytes,
                "sha256_hex": file_hasher.hexdigest(),
                "created_at": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                "chunk_count": chunk_idx,
                "key_version": key_version,
            }
        )

    # Reed-Solomon parity stripes
    k, m = opts.erasure.data_shards, opts.erasure.parity_shards
    parity_entries: List[Tuple[str, bytes]] = []
    stripes: List[dict] = []
    parity_counter = 0

    for stripe_idx in range(0, len(flat_chunks), k):
        group = flat_chunks[stripe_idx : stripe_idx + k]
        data_shards = [b for _, b in group]
        chunk_refs = [n for n, _ in group]
        orig_lens = [len(d) for d in data_shards]
        while len(data_shards) < k:
            data_shards.append(b"")
            chunk_refs.append("")
            orig_lens.append(0)
        shard_len, parity_payloads = encode_parity_stripe(opts.erasure, data_shards)
        p_refs: List[str] = []
        for p_idx, payload in enumerate(parity_payloads):
            parity_counter += 1
            p_name = f"parity/parity_{parity_counter:06d}.bin"
            p_frame = encode_parity_frame(stripe_idx // k, p_idx, opts.erasure, shard_len, payload)
            integrity_entries[p_name] = hashlib.sha256(p_frame).hexdigest()
            p_refs.append(p_name)
            parity_entries.append((p_name, p_frame))
        stripes.append(
            {
                "stripe_id": stripe_idx // k,
                "data_shards_k": k,
                "parity_shards_m": m,
                "shard_len": shard_len,
                "chunk_refs": chunk_refs,
                "original_lengths": orig_lens,
                "parity_refs": p_refs,
            }
        )

    catalog = {"format_version": CTGRAPH_FORMAT_VERSION, "files": file_meta}
    metadata_bin = encode_metadata_frame(container_id_bytes, opts.cipher, dek, key_version, catalog)
    integrity_entries["metadata.bin"] = hashlib.sha256(metadata_bin).hexdigest()

    env_name = f"key_envelopes/envelope_{key_version:04d}.bin"
    env_bytes = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8")
    integrity_entries[env_name] = hashlib.sha256(env_bytes).hexdigest()

    pub_bytes = json.dumps(recipient_public.to_dict(), indent=2, sort_keys=True).encode("utf-8")
    integrity_entries["public_key.bin"] = hashlib.sha256(pub_bytes).hexdigest()

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    rec_manifest = {
        "format_version": CTGRAPH_FORMAT_VERSION,
        "erasure_config": {"data_shards": k, "parity_shards": m},
        "stripes": stripes,
        "rotation_audit": [
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": now_iso,
                "from_version": None,
                "to_version": key_version,
                "reason": "initial",
                "status": "committed",
            }
        ],
    }
    rec_bytes = json.dumps(rec_manifest, indent=2, sort_keys=True).encode("utf-8")
    integrity_entries["recovery/recovery_manifest.bin"] = hashlib.sha256(rec_bytes).hexdigest()

    merkle_root = compute_merkle_root(integrity_entries)
    integrity_tree = {
        "format_version": CTGRAPH_FORMAT_VERSION,
        "entries": dict(sorted(integrity_entries.items())),
        "merkle_root_sha256": merkle_root,
    }
    tree_bytes = json.dumps(integrity_tree, indent=2, sort_keys=True).encode("utf-8")

    manifest = {
        "format_version": CTGRAPH_FORMAT_VERSION,
        "container_id": str(container_uuid),
        "created_at": now_iso,
        "updated_at": now_iso,
        "active_key_version": key_version,
        "cipher": opts.cipher.slug,
        "cipher_id": int(opts.cipher),
        "kem_mode": opts.kem_mode,
        "chunk_size": opts.chunk_size,
        "erasure_coding": {"data_shards": k, "parity_shards": m},
        "recipient_fingerprint": recipient_public.fingerprint,
        "signing_key_fingerprint": sender_signing_key.fingerprint if sender_signing_key else None,
        "rotation_policy": opts.rotation_policy.to_dict(),
        "file_count": len(file_meta),
        "chunk_count": len(chunk_entries),
        "parity_count": len(parity_entries),
        "integrity_root_sha256": merkle_root,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")

    if sender_signing_key:
        sig = sign_manifest(sender_signing_key, manifest_bytes, merkle_root)
        sig_doc = {
            "algorithm": "ed25519",
            "signer_fingerprint": sender_signing_key.fingerprint,
            "signature_hex": sig.hex(),
        }
    else:
        sig_doc = {"algorithm": "unsigned", "signer_fingerprint": None, "signature_hex": None}
    sig_bytes = json.dumps(sig_doc, indent=2, sort_keys=True).encode("utf-8")

    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    with zipfile.ZipFile(tmp_path, "w") as zf:
        zf.writestr("mimetype", CTGRAPH_MIMETYPE.encode("ascii"), compress_type=zipfile.ZIP_STORED)
        zf.writestr("manifest.json", manifest_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("metadata.bin", metadata_bin, compress_type=zipfile.ZIP_STORED)
        zf.writestr("public_key.bin", pub_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr(env_name, env_bytes, compress_type=zipfile.ZIP_DEFLATED)
        for name, data in chunk_entries:
            zf.writestr(name, data, compress_type=zipfile.ZIP_STORED)
        for name, data in parity_entries:
            zf.writestr(name, data, compress_type=zipfile.ZIP_STORED)
        zf.writestr("signatures/manifest.sig", sig_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("recovery/recovery_manifest.bin", rec_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zf.writestr("integrity/integrity_tree.bin", tree_bytes, compress_type=zipfile.ZIP_DEFLATED)
    os.replace(tmp_path, output_path)
    return manifest


def read_validated_archive(container_path: str | Path) -> Dict[str, bytes]:
    try:
        zf = zipfile.ZipFile(container_path, "r")
    except zipfile.BadZipFile as exc:
        raise MalformedContainerError(f"Malformed ZIP archive: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if not infos:
            raise MalformedContainerError("Empty CTgraph archive")
        seen = set()
        entries: Dict[str, bytes] = {}
        for idx, info in enumerate(infos):
            name = info.filename
            if idx == 0:
                if name != "mimetype" or info.compress_type != zipfile.ZIP_STORED:
                    raise MalformedContainerError("First entry must be uncompressed 'mimetype'")
            # Reject symlinks (external_attr top 16 bits contain Unix mode)
            unix_mode = (info.external_attr >> 16) & 0xF000
            if unix_mode == stat.S_IFLNK:
                raise UnsafeArchivePathError(f"Symlink entry forbidden: {name!r}")
            validate_archive_entry_path(name)
            if name in seen:
                raise MalformedContainerError(f"Duplicate archive entry: {name}")
            seen.add(name)

            comp_size = max(info.compress_size, 1)
            if info.compress_type != zipfile.ZIP_STORED and info.file_size / comp_size > _MAX_EXPANSION_RATIO and info.file_size > 1024 * 1024:
                raise MalformedContainerError(f"ZIP bomb expansion ratio exceeded for {name}")
            if not name.startswith("encrypted_data/") and not name.startswith("parity/") and info.file_size > _MAX_CONTROL_ENTRY_BYTES:
                raise MalformedContainerError(f"Control entry exceeds max size: {name}")

            data = zf.read(info)
            if len(data) != info.file_size:
                raise MalformedContainerError(f"Entry size mismatch for {name}")
            entries[name] = data

        if entries.get("mimetype") != CTGRAPH_MIMETYPE.encode("ascii"):
            raise MalformedContainerError("Invalid CTgraph mimetype")
        return entries


def inspect_container(
    container_path: str | Path,
    trusted_signer_public: Optional[PublicKeyBundle] = None,
) -> dict:
    entries = read_validated_archive(container_path)
    for req in ("manifest.json", "public_key.bin", "integrity/integrity_tree.bin"):
        if req not in entries:
            raise MalformedContainerError(f"Missing {req}")

    manifest_bytes = entries["manifest.json"]
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    public_key = json.loads(entries["public_key.bin"].decode("utf-8"))
    tree = json.loads(entries["integrity/integrity_tree.bin"].decode("utf-8"))

    recomputed_root = compute_merkle_root(tree["entries"])
    missing_entries: List[str] = []
    corrupted_entries: List[str] = []

    if recomputed_root != manifest["integrity_root_sha256"] or tree["merkle_root_sha256"] != manifest["integrity_root_sha256"]:
        corrupted_entries.append("integrity/integrity_tree.bin")

    for path, expected in tree["entries"].items():
        if path not in entries:
            missing_entries.append(path)
        else:
            actual = hashlib.sha256(entries[path]).hexdigest()
            if actual != expected:
                corrupted_entries.append(path)

    sig_raw = entries.get("signatures/manifest.sig")
    if not sig_raw:
        sig_status = "missing"
    else:
        sig_doc = json.loads(sig_raw.decode("utf-8"))
        if sig_doc.get("algorithm") == "unsigned":
            sig_status = "unsigned"
        elif trusted_signer_public is not None:
            sig_bytes = bytes.fromhex(sig_doc["signature_hex"])
            verify_manifest_signature(
                trusted_signer_public, manifest_bytes, manifest["integrity_root_sha256"], sig_bytes
            )
            sig_status = "verified"
        else:
            sig_status = "signed-unverified-no-trusted-key"

    env_versions = sorted(
        json.loads(entries[k].decode("utf-8"))["key_version"]
        for k in entries
        if _ENVELOPE_RE.match(k)
    )

    return {
        "format_valid": True,
        "manifest": manifest,
        "public_key": public_key,
        "signature_status": sig_status,
        "integrity_valid": not missing_entries and not corrupted_entries,
        "missing_entries": missing_entries,
        "corrupted_entries": corrupted_entries,
        "envelope_versions": env_versions,
        "access_mode": "public-key-only",
    }
