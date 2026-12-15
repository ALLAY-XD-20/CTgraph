"""TIME-SWAP Anti-Clone and Container Authenticity Protection Module.

Implements:
- Cryptographic container identity (never relying on filename alone)
- Offline owner signature verification using trusted public keys
- Complete manifest, security-critical metadata, key envelope, and per-chunk verification
- External trusted version rollback detection
- HMAC-protected Container Identity Registry
- Non-destructive quarantine of untrusted, counterfeit, or malformed containers
- Sanitized security event audit logging (zero secret/key/plaintext leakage)
- 4-way classification: genuine_original, bit_for_bit_copy_of_genuine, unauthorized_copy, modified_counterfeit
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import struct
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from .container import compute_merkle_root, parse_chunk_frame, read_validated_archive
from .errors import (
    AuthenticityError,
    CtgraphError,
    MalformedContainerError,
    QuarantinedContainerError,
    RollbackDetectedError,
    SignatureInvalidError,
)
from .openssl_backend import PublicKeyBundle, verify_manifest_signature

_CHUNK_RE = re.compile(r"^encrypted_data/file_\d{4,}/chunk_\d{6,}\.bin$")
_ENVELOPE_RE = re.compile(r"^key_envelopes/envelope_\d{4,}\.bin$")

_FORBIDDEN_EVENT_FIELDS = {
    "private_key",
    "passphrase",
    "password",
    "user_code",
    "ed25519_seed_b64",
    "x25519_secret_b64",
    "mlkem768_dk_b64",
    "rsa4096_pkcs8_pem",
    "dek",
    "plaintext",
    "secret",
}


class AuthenticityClassification(str, Enum):
    GENUINE_ORIGINAL = "genuine_original"
    BIT_FOR_BIT_COPY_OF_GENUINE = "bit_for_bit_copy_of_genuine"
    UNAUTHORIZED_COPY = "unauthorized_copy"
    MODIFIED_COUNTERFEIT = "modified_counterfeit"


def _sanitize_event_data(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in _FORBIDDEN_EVENT_FIELDS else _sanitize_event_data(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_sanitize_event_data(v) for v in obj]
    return obj


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            blk = fh.read(65536)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


@dataclass
class AuthenticityReport:
    authentic: bool
    classification: AuthenticityClassification
    container_id: Optional[str]
    owner_fingerprint: Optional[str]
    file_sha256: str
    manifest_sha256: Optional[str]
    integrity_root_sha256: Optional[str]
    active_key_version: Optional[int]
    signature_valid: bool
    manifest_valid: bool
    key_envelopes_valid: bool
    chunks_valid: bool
    rollback_detected: bool
    quarantined: bool
    quarantine_path: Optional[str] = None
    findings: List[str] = field(default_factory=list)
    corrupted_chunks: List[str] = field(default_factory=list)
    invalid_envelopes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "authentic": self.authentic,
            "classification": self.classification.value,
            "container_id": self.container_id,
            "owner_fingerprint": self.owner_fingerprint,
            "file_sha256": self.file_sha256,
            "manifest_sha256": self.manifest_sha256,
            "integrity_root_sha256": self.integrity_root_sha256,
            "active_key_version": self.active_key_version,
            "signature_valid": self.signature_valid,
            "manifest_valid": self.manifest_valid,
            "key_envelopes_valid": self.key_envelopes_valid,
            "chunks_valid": self.chunks_valid,
            "rollback_detected": self.rollback_detected,
            "quarantined": self.quarantined,
            "quarantine_path": self.quarantine_path,
            "findings": self.findings,
            "corrupted_chunks": self.corrupted_chunks,
            "invalid_envelopes": self.invalid_envelopes,
        }


class ContainerIdentityRegistry:
    """Protected, integrity-sealed registry of trusted owner keys, container identities,
    version history (for rollback detection), quarantine entries, and sanitized security events.
    """

    def __init__(self, registry_path: str | Path, hmac_key: Optional[bytes] = None) -> None:
        self.path = Path(registry_path)
        self.hmac_key = hmac_key or self._load_or_create_local_seal_key(self.path)
        self.trusted_public_keys: Dict[str, dict] = {}
        self.containers: Dict[str, dict] = {}
        self.quarantined: List[dict] = []
        self.security_events: List[dict] = []
        if self.path.exists():
            self._load()
        else:
            self.save()

    @staticmethod
    def _load_or_create_local_seal_key(reg_path: Path) -> bytes:
        key_path = reg_path.with_suffix(reg_path.suffix + ".seal.key")
        if key_path.exists():
            return key_path.read_bytes()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        k = os.urandom(32)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, k)
        finally:
            os.close(fd)
        return k

    def _compute_seal(self, payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.hmac_key, b"CTGRAPH-REGISTRY-V1\x00" + canonical, hashlib.sha256).hexdigest()

    def _load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        seal = raw.get("registry_hmac_sha256", "")
        body = raw.get("payload", {})
        expected = self._compute_seal(body)
        if not hmac.compare_digest(seal, expected):
            raise AuthenticityError("Container identity registry integrity seal invalid (possible tampering)")
        self.trusted_public_keys = dict(body.get("trusted_public_keys", {}))
        self.containers = dict(body.get("containers", {}))
        self.quarantined = list(body.get("quarantined", []))
        self.security_events = list(body.get("security_events", []))

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = {
            "format_version": 1,
            "trusted_public_keys": self.trusted_public_keys,
            "containers": self.containers,
            "quarantined": self.quarantined,
            "security_events": self.security_events,
        }
        doc = {
            "payload": body,
            "registry_hmac_sha256": self._compute_seal(body),
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def trust_public_key(self, public_key: PublicKeyBundle) -> None:
        self.trusted_public_keys[public_key.fingerprint] = public_key.to_dict()
        self.record_event("trusted_key_pinned", {"fingerprint": public_key.fingerprint, "key_id": public_key.key_id})
        self.save()

    def get_trusted_public_key(self, fingerprint: str) -> Optional[PublicKeyBundle]:
        raw = self.trusted_public_keys.get(fingerprint)
        return PublicKeyBundle.from_dict(raw) if raw else None

    def register_genuine_container(
        self,
        container_path: str | Path,
        report: AuthenticityReport,
        updated_at: str,
    ) -> None:
        if not report.authentic or not report.container_id or not report.owner_fingerprint:
            raise AuthenticityError("Cannot register unverified or counterfeit container as genuine")
        norm_path = str(Path(container_path).resolve())
        existing = self.containers.get(report.container_id)
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        hist_entry = {
            "key_version": report.active_key_version,
            "manifest_sha256": report.manifest_sha256,
            "integrity_root_sha256": report.integrity_root_sha256,
            "file_sha256": report.file_sha256,
            "updated_at": updated_at,
            "recorded_at": now_iso,
        }
        if existing is None:
            self.containers[report.container_id] = {
                "container_id": report.container_id,
                "owner_fingerprint": report.owner_fingerprint,
                "primary_path": norm_path,
                "highest_seen_key_version": report.active_key_version,
                "highest_seen_updated_at": updated_at,
                "latest_manifest_sha256": report.manifest_sha256,
                "latest_integrity_root_sha256": report.integrity_root_sha256,
                "known_genuine_file_hashes": [report.file_sha256],
                "history": [hist_entry],
            }
        else:
            existing["highest_seen_key_version"] = max(
                int(existing["highest_seen_key_version"]), int(report.active_key_version or 0)
            )
            if updated_at >= existing["highest_seen_updated_at"]:
                existing["highest_seen_updated_at"] = updated_at
                existing["latest_manifest_sha256"] = report.manifest_sha256
                existing["latest_integrity_root_sha256"] = report.integrity_root_sha256
            if report.file_sha256 not in existing["known_genuine_file_hashes"]:
                existing["known_genuine_file_hashes"].append(report.file_sha256)
            existing["history"].append(hist_entry)
        self.record_event(
            "container_registered",
            {
                "container_id": report.container_id,
                "owner_fingerprint": report.owner_fingerprint,
                "key_version": report.active_key_version,
                "classification": report.classification.value,
            },
        )
        self.save()

    def record_quarantine(self, source_path: Path, quarantine_copy_path: Optional[Path], report: AuthenticityReport) -> None:
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        entry = {
            "timestamp": now_iso,
            "source_path": str(source_path),
            "quarantine_copy_path": str(quarantine_copy_path) if quarantine_copy_path else None,
            "file_sha256": report.file_sha256,
            "container_id": report.container_id,
            "classification": report.classification.value,
            "findings": list(report.findings),
        }
        self.quarantined.append(entry)
        self.record_event("container_quarantined", entry)
        self.save()

    def record_event(self, event_type: str, detail: dict) -> None:
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        self.security_events.append(
            {
                "timestamp": now_iso,
                "event_type": event_type,
                "detail": _sanitize_event_data(detail),
            }
        )


def quarantine_container(
    container_path: str | Path,
    quarantine_dir: str | Path,
    report: AuthenticityReport,
    registry: Optional[ContainerIdentityRegistry] = None,
) -> Path:
    """Copy an untrusted/counterfeit/malformed container into an isolated read-only
    quarantine directory with a metadata receipt. Never modifies the original container.
    """
    src = Path(container_path)
    qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", src.name)[:64]
    q_file = qdir / f"{report.file_sha256[:16]}_{safe_name}.quarantined"
    if q_file.exists():
        os.chmod(q_file, stat.S_IRUSR | stat.S_IWUSR)
    shutil.copyfile(src, q_file)
    os.chmod(q_file, stat.S_IRUSR)  # 0400 read-only non-executable

    receipt = q_file.with_suffix(".quarantine.json")
    receipt.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    report.quarantined = True
    report.quarantine_path = str(q_file)
    if registry is not None:
        registry.record_quarantine(src, q_file, report)
    return q_file


def verify_container_authenticity(
    container_path: str | Path,
    registry: Optional[ContainerIdentityRegistry] = None,
    trusted_public_keys: Optional[List[PublicKeyBundle]] = None,
    quarantine_dir: Optional[str | Path] = None,
    expected_container_id: Optional[str] = None,
) -> AuthenticityReport:
    """Perform complete anti-clone & authenticity verification before recovery.

    Never uses filename to identify or authorize a container.
    Never modifies the original container file.
    """
    src = Path(container_path)
    file_hash = _file_sha256(src)
    findings: List[str] = []
    corrupted_chunks: List[str] = []
    invalid_envelopes: List[str] = []

    trusted_map: Dict[str, PublicKeyBundle] = {}
    if registry is not None:
        for fp, raw_pk in registry.trusted_public_keys.items():
            trusted_map[fp] = PublicKeyBundle.from_dict(raw_pk)
    if trusted_public_keys:
        for pk in trusted_public_keys:
            trusted_map[pk.fingerprint] = pk

    # Step 1: Strict archive read (ZIP Slip / malformed / bomb protection)
    try:
        entries = read_validated_archive(src)
    except CtgraphError as exc:
        findings.append(f"malformed_container: {exc}")
        report = AuthenticityReport(
            authentic=False,
            classification=AuthenticityClassification.MODIFIED_COUNTERFEIT,
            container_id=None,
            owner_fingerprint=None,
            file_sha256=file_hash,
            manifest_sha256=None,
            integrity_root_sha256=None,
            active_key_version=None,
            signature_valid=False,
            manifest_valid=False,
            key_envelopes_valid=False,
            chunks_valid=False,
            rollback_detected=False,
            quarantined=False,
            findings=findings,
        )
        if quarantine_dir:
            quarantine_container(src, quarantine_dir, report, registry)
        elif registry:
            registry.record_event("authenticity_failed", report.to_dict())
            registry.save()
        return report

    # Step 2: Parse manifest, public_key.bin, integrity_tree.bin, manifest.sig
    try:
        manifest_bytes = entries["manifest.json"]
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        container_id = str(manifest["container_id"])
        uuid.UUID(container_id)
        active_ver = int(manifest["active_key_version"])
        integrity_root = str(manifest["integrity_root_sha256"])
        recip_fp = str(manifest["recipient_fingerprint"])
        pub_doc = json.loads(entries["public_key.bin"].decode("utf-8"))
        tree = json.loads(entries["integrity/integrity_tree.bin"].decode("utf-8"))
        sig_doc = json.loads(entries["signatures/manifest.sig"].decode("utf-8"))
    except Exception as exc:
        findings.append(f"modified_manifest: invalid control structure ({exc})")
        report = AuthenticityReport(
            authentic=False,
            classification=AuthenticityClassification.MODIFIED_COUNTERFEIT,
            container_id=None,
            owner_fingerprint=None,
            file_sha256=file_hash,
            manifest_sha256=None,
            integrity_root_sha256=None,
            active_key_version=None,
            signature_valid=False,
            manifest_valid=False,
            key_envelopes_valid=False,
            chunks_valid=False,
            rollback_detected=False,
            quarantined=False,
            findings=findings,
        )
        if quarantine_dir:
            quarantine_container(src, quarantine_dir, report, registry)
        elif registry:
            registry.record_event("authenticity_failed", report.to_dict())
            registry.save()
        return report

    # Step 3: Check manifest & public_key consistency and Merkle root
    manifest_valid = True
    if pub_doc.get("fingerprint") != recip_fp:
        manifest_valid = False
        findings.append("modified_manifest: public_key.bin fingerprint mismatch with manifest")

    if expected_container_id and container_id != expected_container_id:
        manifest_valid = False
        findings.append("modified_manifest: container_id does not match expected cryptographic identity")

    recomputed_root = compute_merkle_root(tree.get("entries", {}))
    if recomputed_root != integrity_root or tree.get("merkle_root_sha256") != integrity_root:
        manifest_valid = False
        findings.append("modified_manifest: integrity_tree Merkle root mismatch")

    # Verify non-chunk control entries against integrity_tree
    for entry_name, expected_hash in tree.get("entries", {}).items():
        if _CHUNK_RE.match(entry_name):
            continue
        if entry_name not in entries:
            manifest_valid = False
            findings.append(f"modified_manifest: missing entry {entry_name}")
        elif hashlib.sha256(entries[entry_name]).hexdigest() != expected_hash:
            manifest_valid = False
            if _ENVELOPE_RE.match(entry_name):
                invalid_envelopes.append(entry_name)
                findings.append(f"incorrect_key_envelope: hash mismatch on {entry_name}")
            else:
                findings.append(f"modified_manifest: hash mismatch on {entry_name}")

    # Step 4: Offline signature verification against previously trusted public keys
    signature_valid = False
    untrusted_signer = False
    signer_fp = sig_doc.get("signer_fingerprint")
    if sig_doc.get("algorithm") != "ed25519" or not signer_fp or not sig_doc.get("signature_hex"):
        findings.append("invalid_signature: missing or unsigned manifest signature")
        untrusted_signer = True
    else:
        trusted_signer = trusted_map.get(signer_fp)
        if trusted_signer is None:
            findings.append(f"unauthorized_signer: signer fingerprint {signer_fp} is not in trusted keys")
            untrusted_signer = True
        else:
            try:
                verify_manifest_signature(
                    trusted_signer,
                    manifest_bytes,
                    integrity_root,
                    bytes.fromhex(sig_doc["signature_hex"]),
                )
                signature_valid = True
            except SignatureInvalidError as exc:
                findings.append(f"invalid_signature: {exc}")

    # Step 5: Verify every key envelope (version, recipient fingerprint, status)
    key_envelopes_valid = True
    found_active_env = False
    for name in sorted(entries.keys()):
        if not _ENVELOPE_RE.match(name):
            continue
        try:
            env = json.loads(entries[name].decode("utf-8"))
            if env.get("recipient_fingerprint") != recip_fp:
                key_envelopes_valid = False
                invalid_envelopes.append(name)
                findings.append(f"incorrect_key_envelope: recipient mismatch in {name}")
            if int(env.get("key_version", -1)) == active_ver:
                found_active_env = True
            if env.get("status") == "revoked" and int(env.get("key_version", -1)) == active_ver:
                key_envelopes_valid = False
                invalid_envelopes.append(name)
                findings.append(f"incorrect_key_envelope: active envelope {name} is revoked")
        except Exception as exc:
            key_envelopes_valid = False
            invalid_envelopes.append(name)
            findings.append(f"incorrect_key_envelope: malformed {name} ({exc})")
    if not found_active_env:
        key_envelopes_valid = False
        findings.append(f"incorrect_key_envelope: missing active envelope for version {active_ver}")

    # Step 6: Verify each encrypted chunk (Merkle hash + CTGK binary header) before accepting
    chunks_valid = True
    for name in sorted(entries.keys()):
        if not _CHUNK_RE.match(name):
            continue
        expected_h = tree.get("entries", {}).get(name)
        actual_h = hashlib.sha256(entries[name]).hexdigest()
        if not expected_h or actual_h != expected_h:
            chunks_valid = False
            corrupted_chunks.append(name)
            findings.append(f"corrupted_chunk: SHA-256 mismatch on {name}")
            continue
        try:
            parse_chunk_frame(entries[name])
        except Exception as exc:
            chunks_valid = False
            corrupted_chunks.append(name)
            findings.append(f"corrupted_chunk: invalid CTGK header on {name} ({exc})")

    # Step 7: External version rollback detection via Protected Registry
    rollback_detected = False
    reg_record = registry.containers.get(container_id) if registry is not None else None
    if reg_record is not None:
        highest_ver = int(reg_record["highest_seen_key_version"])
        highest_ts = str(reg_record["highest_seen_updated_at"])
        if active_ver < highest_ver:
            rollback_detected = True
            findings.append(
                f"rollback_detected: presented key_version {active_ver} < trusted registry version {highest_ver}"
            )
        elif active_ver == highest_ver:
            updated_at = str(manifest.get("updated_at", ""))
            if updated_at and updated_at < highest_ts:
                rollback_detected = True
                findings.append("rollback_detected: container timestamp regressed for active key version")
            elif (
                reg_record.get("latest_manifest_sha256")
                and manifest_sha != reg_record["latest_manifest_sha256"]
                and file_hash not in reg_record.get("known_genuine_file_hashes", [])
            ):
                # Same key_version & timestamp, conflicting manifest hash -> forked/modified state
                manifest_valid = False
                findings.append("modified_manifest: manifest diverges from trusted registry record at same key_version")

    # Step 8: 4-way classification
    all_crypto_ok = signature_valid and manifest_valid and key_envelopes_valid and chunks_valid and not rollback_detected

    if all_crypto_ok:
        norm_src = str(src.resolve())
        if reg_record is not None and (
            file_hash in reg_record.get("known_genuine_file_hashes", [])
            and norm_src != reg_record.get("primary_path")
        ):
            classification = AuthenticityClassification.BIT_FOR_BIT_COPY_OF_GENUINE
        else:
            classification = AuthenticityClassification.GENUINE_ORIGINAL
        authentic = True
    else:
        authentic = False
        # Distinguish unauthorized copy vs modified counterfeit:
        # If signer is untrusted/missing AND no existing registered container is being forged/tampered
        # (or the archive itself is internally consistent under an untrusted/unsigned identity),
        # classify as UNAUTHORIZED_COPY; otherwise MODIFIED_COUNTERFEIT.
        if untrusted_signer and not rollback_detected and not corrupted_chunks and not invalid_envelopes and reg_record is None:
            classification = AuthenticityClassification.UNAUTHORIZED_COPY
        elif untrusted_signer and signature_valid is False and "unauthorized_signer:" in " ".join(findings) and reg_record is None:
            classification = AuthenticityClassification.UNAUTHORIZED_COPY
        else:
            classification = AuthenticityClassification.MODIFIED_COUNTERFEIT

    report = AuthenticityReport(
        authentic=authentic,
        classification=classification,
        container_id=container_id,
        owner_fingerprint=signer_fp,
        file_sha256=file_hash,
        manifest_sha256=manifest_sha,
        integrity_root_sha256=integrity_root,
        active_key_version=active_ver,
        signature_valid=signature_valid,
        manifest_valid=manifest_valid,
        key_envelopes_valid=key_envelopes_valid,
        chunks_valid=chunks_valid,
        rollback_detected=rollback_detected,
        quarantined=False,
        findings=findings,
        corrupted_chunks=corrupted_chunks,
        invalid_envelopes=invalid_envelopes,
    )

    if not authentic:
        if quarantine_dir is not None:
            quarantine_container(src, quarantine_dir, report, registry)
        elif registry is not None:
            registry.record_event("authenticity_rejected", report.to_dict())
            registry.save()
    elif registry is not None:
        registry.record_event(
            "authenticity_verified",
            {
                "container_id": container_id,
                "classification": classification.value,
                "file_sha256": file_hash,
                "key_version": active_ver,
            },
        )
        registry.save()

    return report


def enforce_authenticity_before_recovery(
    container_path: str | Path,
    registry: Optional[ContainerIdentityRegistry] = None,
    trusted_public_keys: Optional[List[PublicKeyBundle]] = None,
    quarantine_dir: Optional[str | Path] = None,
    expected_container_id: Optional[str] = None,
    allow_erasure_repair: bool = False,
) -> AuthenticityReport:
    """Gate recovery behind full anti-clone & authenticity verification."""
    report = verify_container_authenticity(
        container_path=container_path,
        registry=registry,
        trusted_public_keys=trusted_public_keys,
        quarantine_dir=None if allow_erasure_repair else quarantine_dir,
        expected_container_id=expected_container_id,
    )
    if report.rollback_detected:
        if quarantine_dir and not report.quarantined:
            quarantine_container(container_path, quarantine_dir, report, registry)
        raise RollbackDetectedError("; ".join(report.findings))

    hard_failure = (
        not report.signature_valid
        or not report.manifest_valid
        or not report.key_envelopes_valid
        or (not allow_erasure_repair and not report.chunks_valid)
    )
    if hard_failure:
        if quarantine_dir and not report.quarantined:
            quarantine_container(container_path, quarantine_dir, report, registry)
        if report.quarantined:
            raise QuarantinedContainerError(
                f"Container quarantined ({report.classification.value}): {'; '.join(report.findings)}"
            )
        raise AuthenticityError(
            f"Authenticity verification failed ({report.classification.value}): {'; '.join(report.findings)}"
        )
    return report
