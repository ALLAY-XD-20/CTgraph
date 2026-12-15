"""Offline-first synchronization journal, checkpoints, retry queue, and resumable client."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional


@dataclass
class ChunkCheckpoint:
    chunk_path: str
    sha256_hex: str
    state: str = "pending"  # pending | uploaded | verified | failed_retryable
    attempts: int = 0
    next_retry_at: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "chunk_path": self.chunk_path,
            "sha256_hex": self.sha256_hex,
            "state": self.state,
            "attempts": self.attempts,
            "next_retry_at": self.next_retry_at,
        }


@dataclass
class SyncJournal:
    container_id: str
    operation_id: str
    direction: str
    created_at: str
    updated_at: str
    online: bool = False
    checkpoints: Dict[str, ChunkCheckpoint] = field(default_factory=dict)

    @classmethod
    def create(cls, container_id: str, operation_id: str, direction: str, chunk_hashes: Dict[str, str]) -> "SyncJournal":
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        cps = {
            k: ChunkCheckpoint(chunk_path=k, sha256_hex=v)
            for k, v in sorted(chunk_hashes.items())
        }
        return cls(
            container_id=container_id,
            operation_id=operation_id,
            direction=direction,
            created_at=now,
            updated_at=now,
            online=False,
            checkpoints=cps,
        )

    def mark_verified(self, chunk_path: str) -> None:
        if chunk_path in self.checkpoints:
            cp = self.checkpoints[chunk_path]
            cp.state = "verified"
            cp.next_retry_at = None
            self.updated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def mark_connection_lost(self, chunk_path: str) -> None:
        self.online = False
        now = datetime.now(timezone.utc)
        if chunk_path in self.checkpoints:
            cp = self.checkpoints[chunk_path]
            cp.attempts += 1
            delay = 2 ** min(cp.attempts, 8)
            cp.state = "failed_retryable"
            cp.next_retry_at = (now + timedelta(seconds=delay)).isoformat().replace("+00:00", "Z")
            self.updated_at = now.isoformat().replace("+00:00", "Z")

    def pending_chunks(self, now: Optional[datetime] = None, ignore_backoff: bool = False) -> List[ChunkCheckpoint]:
        now = now or datetime.now(timezone.utc)
        out: List[ChunkCheckpoint] = []
        for cp in self.checkpoints.values():
            if cp.state == "verified":
                continue
            if cp.state in ("pending", "uploaded") or ignore_backoff or not cp.next_retry_at:
                out.append(cp)
            else:
                retry_dt = datetime.fromisoformat(cp.next_retry_at.replace("Z", "+00:00"))
                if now >= retry_dt:
                    out.append(cp)
        return out

    def save_atomic(self, path: str | Path) -> None:
        p = Path(path)
        tmp = p.with_suffix(p.suffix + ".tmp")
        payload = {
            "container_id": self.container_id,
            "operation_id": self.operation_id,
            "direction": self.direction,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "online": self.online,
            "checkpoints": {k: v.to_dict() for k, v in self.checkpoints.items()},
        }
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, p)

    @classmethod
    def load(cls, path: str | Path) -> "SyncJournal":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        cps = {
            k: ChunkCheckpoint(**v) for k, v in d["checkpoints"].items()
        }
        return cls(
            container_id=d["container_id"],
            operation_id=d["operation_id"],
            direction=d["direction"],
            created_at=d["created_at"],
            updated_at=d["updated_at"],
            online=d["online"],
            checkpoints=cps,
        )


def resumable_chunk_sync(
    journal: SyncJournal,
    journal_path: str | Path,
    chunks: Dict[str, bytes],
    transport_put: Callable[[str, bytes, str], bool],
    ignore_backoff: bool = False,
) -> dict:
    """Idempotently upload/download pending chunks, preserving checkpoints on connection loss."""
    transferred = 0
    skipped_verified = sum(1 for cp in journal.checkpoints.values() if cp.state == "verified")
    failed: List[str] = []

    for cp in journal.pending_chunks(ignore_backoff=ignore_backoff):
        payload = chunks[cp.chunk_path]
        digest = hashlib.sha256(payload).hexdigest()
        if digest != cp.sha256_hex:
            raise ValueError(f"Local chunk hash mismatch for {cp.chunk_path}")
        try:
            ok = transport_put(cp.chunk_path, payload, digest)
        except ConnectionError:
            ok = False

        if ok:
            journal.online = True
            journal.mark_verified(cp.chunk_path)
            transferred += 1
        else:
            journal.mark_connection_lost(cp.chunk_path)
            failed.append(cp.chunk_path)
        journal.save_atomic(journal_path)

    return {
        "operation_id": journal.operation_id,
        "online": journal.online,
        "skipped_verified": skipped_verified,
        "newly_verified": transferred,
        "pending_or_failed": failed,
        "complete": all(cp.state == "verified" for cp in journal.checkpoints.values()),
    }
