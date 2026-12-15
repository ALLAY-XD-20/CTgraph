"""Systematic GF(2^8) Reed-Solomon erasure coding for TIME-SWAP .CTgraph."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import InsufficientRedundancyError, IntegrityFailedError, MalformedContainerError

# Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
_PRIM = 0x11D
_EXP = [0] * 512
_LOG = [0] * 256

def _init_gf_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= _PRIM
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]

_init_gf_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(2^8) division by zero")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] + 255 - _LOG[b]) % 255]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(2^8) zero has no inverse")
    return _EXP[255 - _LOG[a]]


def _build_encoding_matrix(k: int, m: int) -> List[List[int]]:
    """Build a systematic (k + m) x k matrix where top k rows are I_k and bottom m rows are Cauchy."""
    if k <= 0 or m <= 0 or k + m > 256:
        raise MalformedContainerError("GF(2^8) Reed-Solomon requires k>=1, m>=1, k+m<=256")
    mat: List[List[int]] = []
    for r in range(k):
        row = [0] * k
        row[r] = 1
        mat.append(row)
    # Cauchy parity rows: A[i][j] = 1 / ((k + i) ^ j)
    for i in range(m):
        x = k + i
        row = [_gf_inv(x ^ j) for j in range(k)]
        mat.append(row)
    return mat


def _invert_matrix(mat: List[List[int]]) -> List[List[int]]:
    n = len(mat)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for col in range(n):
        pivot = None
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot = r
                break
        if pivot is None:
            raise MalformedContainerError("Singular erasure decoding matrix")
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_p = _gf_inv(aug[col][col])
        aug[col] = [_gf_mul(v, inv_p) for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0:
                factor = aug[r][col]
                aug[r] = [aug[r][c] ^ _gf_mul(factor, aug[col][c]) for c in range(2 * n)]
    return [row[n:] for row in aug]


def _mat_mul_shards(matrix_rows: List[List[int]], shards: List[bytes], shard_len: int) -> List[bytes]:
    mul_tables = [[_gf_mul(coef, b) for b in range(256)] for coef in range(256)]
    out: List[bytes] = []
    for row in matrix_rows:
        acc = bytearray(shard_len)
        for coef, shard in zip(row, shards):
            if coef == 0:
                continue
            if coef == 1:
                for idx in range(shard_len):
                    acc[idx] ^= shard[idx]
            else:
                tbl = mul_tables[coef]
                for idx in range(shard_len):
                    acc[idx] ^= tbl[shard[idx]]
        out.append(bytes(acc))
    return out


@dataclass(frozen=True)
class ErasureConfig:
    data_shards: int = 4
    parity_shards: int = 2

    def validate(self) -> None:
        if self.data_shards < 1 or self.parity_shards < 1 or self.data_shards + self.parity_shards > 256:
            raise MalformedContainerError("Invalid Reed-Solomon (k, m) parameters")


def encode_parity_stripe(config: ErasureConfig, data_shards: List[bytes]) -> Tuple[int, List[bytes]]:
    config.validate()
    if len(data_shards) != config.data_shards:
        raise MalformedContainerError(f"Expected {config.data_shards} data shards, got {len(data_shards)}")
    shard_len = max((len(s) for s in data_shards), default=1)
    shard_len = max(shard_len, 1)
    padded = [s + b"\x00" * (shard_len - len(s)) for s in data_shards]
    full_mat = _build_encoding_matrix(config.data_shards, config.parity_shards)
    parity_rows = full_mat[config.data_shards :]
    return shard_len, _mat_mul_shards(parity_rows, padded, shard_len)


def reconstruct_stripe(
    config: ErasureConfig,
    shard_len: int,
    shards: List[Optional[bytes]],
    original_lengths: List[int],
) -> List[bytes]:
    config.validate()
    k, m = config.data_shards, config.parity_shards
    if len(shards) != k + m:
        raise MalformedContainerError(f"Expected {k + m} shards, got {len(shards)}")

    present_indices = [i for i, s in enumerate(shards) if s is not None]
    if len(present_indices) < k:
        raise InsufficientRedundancyError(
            f"Need at least {k} surviving shards, found {len(present_indices)}"
        )

    # Fast path: all k data shards present
    if all(shards[i] is not None for i in range(k)):
        return [shards[i][: original_lengths[i]] for i in range(k)]  # type: ignore[index]

    selected_idx = present_indices[:k]
    selected_shards = [
        (shards[i] + b"\x00" * (shard_len - len(shards[i])))[:shard_len]  # type: ignore[operator]
        for i in selected_idx
    ]
    full_mat = _build_encoding_matrix(k, m)
    sub_mat = [full_mat[i] for i in selected_idx]
    inv_mat = _invert_matrix(sub_mat)
    recovered_padded = _mat_mul_shards(inv_mat, selected_shards, shard_len)
    return [recovered_padded[i][: original_lengths[i]] for i in range(k)]


def encode_parity_frame(
    stripe_id: int, parity_index: int, config: ErasureConfig, shard_len: int, payload: bytes
) -> bytes:
    digest = hashlib.sha256(payload).digest()
    return (
        b"CTGP"
        + struct.pack(">BIIHHI", 1, stripe_id, parity_index, config.data_shards, config.parity_shards, shard_len)
        + digest
        + payload
    )


def decode_parity_frame(raw: bytes) -> Tuple[int, int, ErasureConfig, int, bytes]:
    if len(raw) < 53 or raw[:4] != b"CTGP" or raw[4] != 1:
        raise MalformedContainerError("Invalid CTGP parity frame")
    stripe_id, parity_index, k, m, shard_len = struct.unpack(">IIHHI", raw[5:21])
    expected_hash = raw[21:53]
    payload = raw[53:]
    if hashlib.sha256(payload).digest() != expected_hash:
        raise IntegrityFailedError(f"Parity stripe {stripe_id} shard {parity_index} checksum mismatch")
    cfg = ErasureConfig(k, m)
    cfg.validate()
    return stripe_id, parity_index, cfg, shard_len, payload
