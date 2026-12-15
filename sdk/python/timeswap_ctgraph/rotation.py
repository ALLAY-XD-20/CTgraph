"""Hybrid key rotation engine (15-min scheduled + event-driven) with atomic WAL rollback."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from .container import CTGRAPH_MIMETYPE, compute_merkle_root, read_validated_archive
from .errors import KeyUnavailableError, MalformedContainerError, RotationError
from .openssl_backend import (
    PrivateKeyBundle,
    PublicKeyBundle,
    sign_manifest,
    wrap_dek_for_recipient,
)

ROTATION_REASONS = {
    "scheduled_interval",
    "administrator_requested",
    "suspected_compromise",
    "security_policy_modification",
    "recovery_rekeying",
}


def is_time_rotation_due(manifest: dict, now: Optional[datetime] = None) -> bool:
    pol = manifest.get("rotation_policy", {})
    if not pol.get("time_based_enabled", True):
        return False
    now = now or datetime.now(timezone.utc)
    updated = datetime.fromisoformat(manifest["updated_at"].replace("Z", "+00:00"))
    return (now - updated).total_seconds() >= int(pol.get("interval_seconds", 900))


def _write_archive_from_map(path: Path, entries: Dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("mimetype", CTGRAPH_MIMETYPE.encode("ascii"), compress_type=zipfile.ZIP_STORED)
        for name in sorted(entries.keys()):
            if name == "mimetype":
                continue
            ctype = (
                zipfile.ZIP_STORED
                if name.startswith("encrypted_data/") or name.startswith("parity/") or name == "metadata.bin"
                else zipfile.ZIP_DEFLATED
            )
            zf.writestr(name, entries[name], compress_type=ctype)


def rotate_container_key(
    container_path: str | Path,
    journal_path: str | Path,
    recipient_public: PublicKeyBundle,
    sender_signing_key: Optional[PrivateKeyBundle] = None,
    reason: str = "administrator_requested",
    simulate_crash_before_commit: bool = False,
) -> dict:
    if reason not in ROTATION_REASONS:
        raise RotationError(f"Unsupported rotation reason: {reason}")

    container_path = Path(container_path)
    journal_path = Path(journal_path)
    entries = read_validated_archive(container_path)
    manifest = json.loads(entries["manifest.json"].decode("utf-8"))

    if not manifest["rotation_policy"].get("event_based_enabled", True) and reason != "scheduled_interval":
        raise RotationError("Event-based rotation is disabled by container policy")

    from_version = int(manifest["active_key_version"])
    to_version = from_version + 1
    tx_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    journal = {
        "tx_id": tx_id,
        "started_at": now_iso,
        "from_version": from_version,
        "to_version": to_version,
        "reason": reason,
        "state": "prepared",
    }
    journal_path.write_text(json.dumps(journal, indent=2), encoding="utf-8")

    container_id_bytes = uuid.UUID(manifest["container_id"]).bytes
    new_dek = os.urandom(32)
    new_env = wrap_dek_for_recipient(
        dek=new_dek,
        recipient=recipient_public,
        container_id_bytes=container_id_bytes,
        key_version=to_version,
        previous_key_version=from_version,
        rotation_reason=reason,
        kem_mode=manifest["kem_mode"],
    )
    env_name = f"key_envelopes/envelope_{to_version:04d}.bin"
    entries[env_name] = json.dumps(new_env, indent=2, sort_keys=True).encode("utf-8")

    rec_manifest = json.loads(entries["recovery/recovery_manifest.bin"].decode("utf-8"))
    rec_manifest["rotation_audit"].append(
        {
            "event_id": tx_id,
            "timestamp": now_iso,
            "from_version": from_version,
            "to_version": to_version,
            "reason": reason,
            "status": "committed",
        }
    )
    entries["recovery/recovery_manifest.bin"] = json.dumps(rec_manifest, indent=2, sort_keys=True).encode("utf-8")

    tree_entries = {
        k: hashlib.sha256(v).hexdigest()
        for k, v in entries.items()
        if k not in {"mimetype", "manifest.json", "signatures/manifest.sig", "integrity/integrity_tree.bin"}
    }
    merkle_root = compute_merkle_root(tree_entries)
    tree = {
        "format_version": manifest["format_version"],
        "entries": dict(sorted(tree_entries.items())),
        "merkle_root_sha256": merkle_root,
    }
    entries["integrity/integrity_tree.bin"] = json.dumps(tree, indent=2, sort_keys=True).encode("utf-8")

    manifest["active_key_version"] = to_version
    manifest["updated_at"] = now_iso
    manifest["integrity_root_sha256"] = merkle_root
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    entries["manifest.json"] = manifest_bytes

    if sender_signing_key:
        sig = sign_manifest(sender_signing_key, manifest_bytes, merkle_root)
        sig_doc = {
            "algorithm": "ed25519",
            "signer_fingerprint": sender_signing_key.fingerprint,
            "signature_hex": sig.hex(),
        }
    else:
        sig_doc = {"algorithm": "unsigned", "signer_fingerprint": None, "signature_hex": None}
    entries["signatures/manifest.sig"] = json.dumps(sig_doc, indent=2, sort_keys=True).encode("utf-8")

    staging = container_path.with_suffix(container_path.suffix + ".rotate.tmp")
    _write_archive_from_map(staging, entries)
    if simulate_crash_before_commit:
        raise RotationError("Simulated crash before atomic commit; staging left uncommitted")

    os.replace(staging, container_path)
    journal["state"] = "committed"
    journal_path.write_text(json.dumps(journal, indent=2), encoding="utf-8")
    return manifest


def rollback_incomplete_rotation(container_path: str | Path, journal_path: str | Path) -> Optional[dict]:
    container_path = Path(container_path)
    journal_path = Path(journal_path)
    staging = container_path.with_suffix(container_path.suffix + ".rotate.tmp")
    if staging.exists():
        staging.unlink()
    if not journal_path.exists():
        return None
    journal = json.loads(journal_path.read_text(encoding="utf-8"))
    if journal.get("state") == "prepared":
        journal["state"] = "rolled_back"
        journal_path.write_text(json.dumps(journal, indent=2), encoding="utf-8")
    return journal


def revoke_key_version(
    container_path: str | Path,
    key_version: int,
    sender_signing_key: Optional[PrivateKeyBundle] = None,
) -> None:
    container_path = Path(container_path)
    entries = read_validated_archive(container_path)
    env_name = f"key_envelopes/envelope_{key_version:04d}.bin"
    if env_name not in entries:
        raise KeyUnavailableError(f"Key version {key_version} not found")
    env = json.loads(entries[env_name].decode("utf-8"))
    env["status"] = "revoked"
    entries[env_name] = json.dumps(env, indent=2, sort_keys=True).encode("utf-8")

    manifest = json.loads(entries["manifest.json"].decode("utf-8"))
    tree_entries = {
        k: hashlib.sha256(v).hexdigest()
        for k, v in entries.items()
        if k not in {"mimetype", "manifest.json", "signatures/manifest.sig", "integrity/integrity_tree.bin"}
    }
    merkle_root = compute_merkle_root(tree_entries)
    tree = {
        "format_version": manifest["format_version"],
        "entries": dict(sorted(tree_entries.items())),
        "merkle_root_sha256": merkle_root,
    }
    entries["integrity/integrity_tree.bin"] = json.dumps(tree, indent=2, sort_keys=True).encode("utf-8")
    manifest["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    manifest["integrity_root_sha256"] = merkle_root
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    entries["manifest.json"] = manifest_bytes

    if sender_signing_key:
        sig = sign_manifest(sender_signing_key, manifest_bytes, merkle_root)
        sig_doc = {
            "algorithm": "ed25519",
            "signer_fingerprint": sender_signing_key.fingerprint,
            "signature_hex": sig.hex(),
        }
        entries["signatures/manifest.sig"] = json.dumps(sig_doc, indent=2, sort_keys=True).encode("utf-8")

    staging = container_path.with_suffix(container_path.suffix + ".rotate.tmp")
    _write_archive_from_map(staging, entries)
    os.replace(staging, container_path)
