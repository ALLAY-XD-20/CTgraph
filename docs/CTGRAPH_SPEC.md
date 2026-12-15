# `.CTgraph` Container Format Specification (Version 1.0)

## 1. Overview

A `.CTgraph` file is a standard ZIP archive (PKZIP APPNOTE 6.3.x compatible, UTF-8 filenames flag set) with a deterministic internal layout, authenticated metadata, versioned key envelopes, opaque chunk storage, Reed-Solomon parity shards, and cryptographic integrity structures.

## 2. Canonical Archive Layout

```
<name>.CTgraph (ZIP container)
├── mimetype                         # MUST be first entry, stored (method=0, uncompressed)
├── manifest.json                    # UTF-8 canonical JSON manifest
├── metadata.bin                     # AEAD-encrypted file tree & file metadata
├── public_key.bin                   # Canonical UTF-8 JSON recipient public key bundle
├── key_envelopes/
│   └── envelope_0001.bin            # Versioned key envelope (0001 .. 9999+)
├── encrypted_data/
│   └── file_0001/
│       ├── chunk_000001.bin         # Authenticated encrypted chunk frame
│       └── chunk_000002.bin
├── parity/
│   └── parity_000001.bin            # Reed-Solomon parity shard frame
├── signatures/
│   └── manifest.sig                 # Ed25519 signature envelope (JSON/binary)
├── recovery/
│   └── recovery_manifest.bin        # Authenticated erasure-coding & rotation policy state
└── integrity/
    └── integrity_tree.bin           # Canonical SHA-256 Merkle tree & leaf index
```

## 3. Strict Path & ZIP Safety Rules

1. **First Entry**: `mimetype` MUST be the first entry in the archive, compression method `0` (STORED), exact ASCII content `application/vnd.timeswap.ctgraph+zip` (38 bytes, no trailing newline).
2. **Allowed Paths**: Every archive member MUST match one of:
   - `mimetype`
   - `manifest.json`
   - `metadata.bin`
   - `public_key.bin`
   - `key_envelopes/envelope_[0-9]{4,}\.bin`
   - `encrypted_data/file_[0-9]{4,}/chunk_[0-9]{6,}\.bin`
   - `parity/parity_[0-9]{6,}\.bin`
   - `signatures/manifest.sig`
   - `recovery/recovery_manifest.bin`
   - `integrity/integrity_tree.bin`
3. **Forbidden Paths**: Any entry containing `..`, leading `/`, `\`, NUL (`\x00`), drive letters, duplicate entry names, directory-traversal segments, or Unix symlink mode bits (`0o120000`) MUST cause immediate rejection.
4. **Bomb Protection**: Compressed-to-uncompressed expansion ratio above `20:1` (or uncompressed size exceeding declared manifest size + frame overhead) MUST be rejected before full buffering.

## 4. Binary Frame Formats

All multi-byte integers are **big-endian** (network byte order).

### 4.1 Encrypted Chunk Frame (`encrypted_data/file_XXXX/chunk_XXXXXX.bin`)

```
Offset  Size  Field
0       4     magic          = "CTGK" (0x43 0x54 0x47 0x4B)
4       1     frame_version  = 0x01
5       1     algo_id        = 0x01 (AES-256-GCM) | 0x02 (ChaCha20-Poly1305) | 0x03 (XChaCha20-Poly1305)
6       4     key_version    (uint32 BE)
10      4     file_id        (uint32 BE, 1-based)
14      4     chunk_index    (uint32 BE, 1-based)
18      4     plaintext_len  (uint32 BE)
22      1     nonce_len      (12 for AES-GCM / ChaCha20-Poly1305; 24 for XChaCha20-Poly1305)
23      N     nonce          (12 or 24 bytes)
23+N    C     ciphertext     (plaintext_len bytes)
23+N+C  16    aead_tag       (16 bytes)
```

**Chunk AAD**:
`b"CTGRAPH-CHUNK-V1\x00" || container_id_bytes (16) || key_version (u32 BE) || file_id (u32 BE) || chunk_index (u32 BE) || algo_id (u8) || plaintext_len (u32 BE)`

### 4.2 Parity Frame (`parity/parity_XXXXXX.bin`)

```
Offset  Size  Field
0       4     magic          = "CTGP" (0x43 0x54 0x47 0x50)
4       1     frame_version  = 0x01
5       4     stripe_id      (uint32 BE, 0-based)
9       4     parity_index   (uint32 BE, 0 .. m-1)
13      2     data_shards_k  (uint16 BE)
15      2     parity_shards_m (uint16 BE)
17      4     shard_len      (uint32 BE)
21      32    sha256_digest  (SHA-256 of payload)
53      L     payload        (GF(2^8) Reed-Solomon parity bytes of length shard_len)
```

### 4.3 Encrypted Metadata Blob (`metadata.bin`)

```
Offset  Size  Field
0       4     magic          = "CTGM" (0x43 0x54 0x47 0x4D)
4       1     frame_version  = 0x01
5       1     algo_id        (uint8)
6       4     key_version    (uint32 BE)
10      1     nonce_len      (uint8)
11      N     nonce          (N bytes)
11+N    C     ciphertext     (AEAD-encrypted canonical JSON catalog)
11+N+C  16    aead_tag       (16 bytes)
```

**Metadata AAD**:
`b"CTGRAPH-META-V1\x00" || container_id_bytes (16) || key_version (u32 BE) || algo_id (u8)`

## 5. Key Envelope Format (`key_envelopes/envelope_XXXX.bin`)

Canonical UTF-8 JSON (sorted keys) protected by AEAD key wrapping:

```json
{
  "algo_id": 1,
  "created_at": "2026-12-15T04:30:00Z",
  "dek_aad_context": "CTGRAPH-DEK-WRAP-V1",
  "kem_mode": "hybrid-x25519-mlkem768",
  "key_version": 1,
  "mlkem768_ciphertext_b64": "...",
  "nonce_b64": "...",
  "previous_key_version": null,
  "recipient_fingerprint": "<sha256-hex>",
  "rotation_reason": "initial",
  "rsa4096_wrapped_kek_b64": null,
  "salt_b64": "...",
  "status": "active",
  "user_code_required": false,
  "user_code_policy_id": null,
  "wrapped_dek_b64": "...",
  "x25519_ephemeral_pub_b64": "..."
}
```

## 6. Manifest (`manifest.json`), Signature (`manifest.sig`), Integrity Tree, and Recovery Manifest

- `manifest.json`: Canonical JSON containing `format_version`, `container_id` (UUIDv4), `created_at`, `updated_at`, `active_key_version`, `cipher`, `kem_mode`, `chunk_size`, `erasure_coding: { "algorithm": "reed-solomon-gf256", "k": ..., "m": ... }`, `recipient_fingerprint`, `signing_key_fingerprint`, `rotation_policy`, `file_count`, `chunk_count`, `parity_count`, and `integrity_root_sha256`.
- `integrity/integrity_tree.bin`: Canonical JSON containing per-entry SHA-256 hashes for `metadata.bin`, every `key_envelopes/envelope_*.bin`, every `encrypted_data/.../chunk_*.bin`, every `parity/parity_*.bin`, and `recovery/recovery_manifest.bin`, plus a binary SHA-256 Merkle tree root.
- `signatures/manifest.sig`: Ed25519 signature over `b"CTGRAPH-MANIFEST-V1\x00" || sha256(canonical_manifest_json) || bytes.fromhex(integrity_root_sha256)`.
- `recovery/recovery_manifest.bin`: Authenticated JSON/AEAD structure mapping stripes `(stripe_id, k, m, shard_len, chunk_refs[], parity_refs[])` and historical rotation audit events.
