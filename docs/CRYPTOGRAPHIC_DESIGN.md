# TIME-SWAP Cryptographic Design Document

## 1. Approved Cryptographic Primitives

| Purpose | Primary Standard | Legacy / Alternative | Source |
|---|---|---|---|
| Symmetric AEAD | `AES-256-GCM` (`0x01`) | `ChaCha20-Poly1305` (`0x02`), `XChaCha20-Poly1305` (`0x03`) | NIST SP 800-38D, RFC 8439, draft-irtf-cfrg-xchacha |
| Key Establishment (KEM) | Hybrid `X25519` + `ML-KEM-768` | `RSA-4096` OAEP-SHA256 (legacy interop) | RFC 7748, NIST FIPS 203, RFC 8017 |
| Digital Signatures | `Ed25519` | — | RFC 8032 |
| Key Derivation | `HKDF-SHA256` | — | RFC 5869 |
| Password / Key Protection KDF | `Argon2id` | `scrypt` (fallback when Argon2id unavailable) | RFC 9106, RFC 7914 |
| Hashing & Merkle Tree | `SHA-256` | — | NIST FIPS 180-4 |
| CSPRNG | OS CSPRNG (`getrandom` / `OsRng` / OpenSSL `RAND_bytes`) | — | — |

## 2. Hybrid Key Establishment (`X25519` + `ML-KEM-768`)

To protect against both classical cryptanalysis and future quantum adversaries:

1. Sender generates an ephemeral `X25519` keypair `(eph_sk, eph_pk)` and computes `ss_x25519 = X25519(eph_sk, recipient_x25519_pk)`.
2. Sender runs `ML-KEM-768.Encaps(recipient_mlkem_pk)` -> `(ct_mlkem, ss_mlkem)`.
3. Sender generates a 32-byte random `envelope_salt`.
4. Key Encryption Key (`KEK`) is derived using domain-separated `HKDF-SHA256`:
   ```
   ikm  = ss_x25519 || ss_mlkem || eph_pk || recipient_x25519_pk
   info = "CTGRAPH-HYBRID-KEM-V1\x00" || container_id_bytes || key_version_be || recipient_fingerprint_bytes
   KEK  = HKDF-SHA256(ikm=ikm, salt=envelope_salt, info=info, len=32)
   ```
5. The 32-byte `DEK` is encrypted using `AES-256-GCM(key=KEK, nonce=96-bit CSPRNG, pt=DEK, aad=envelope_aad)`.

Because both `ss_x25519` and `ss_mlkem` enter `HKDF-SHA256`, breaking either classical ECDH or post-quantum ML-KEM alone is insufficient to recover `KEK`.

## 3. Master Key Hierarchy & Per-Chunk Key Derivation

```
Master Identity Keypair (Private keys Argon2id-encrypted at rest; NEVER in .CTgraph)
   │
   ├──► Hybrid KEM Unwrap ──► Container DEK (v1, v2, ... per rotation)
   │                              │
   │                              ├──► Metadata Key = HKDF-SHA256(DEK, container_id, "CTGRAPH-META-KEY-V1" || key_version)
   │                              └──► Chunk Key    = HKDF-SHA256(DEK, file_id || chunk_idx, "CTGRAPH-CHUNK-KEY-V1" || key_version || algo_id)
   │
   └──► Ed25519 Signing Key ──► Manifest + Integrity Root Signature (manifest.sig)
```

Deriving unique per-chunk subkeys ensures that even if two chunks share identical plaintext or nonces were ever misconfigured in an external caller, keys never collide across `(key_version, file_id, chunk_index)`. In addition, every chunk uses a fresh CSPRNG nonce (`12` bytes for AES-256-GCM / ChaCha20-Poly1305; `24` bytes for XChaCha20-Poly1305).

## 4. Hybrid Key Rotation State Machine

- **Default Policy**: Time-based interval = `900s` (15 minutes); event-based rotation enabled for admin requests, suspected compromise, policy modifications, and post-recovery rekeying.
- **Atomic Commit Protocol**:
  1. Write rotation transaction intent (`BEGIN_ROTATION`, target `key_version = V + 1`, reason) to local WAL journal (`rotation_journal.json` / SQLite WAL).
  2. Generate new random `DEK_{V+1}`, encapsulate `envelope_{V+1}.bin` for active recipients.
  3. Preserve all historical envelopes `envelope_1 .. envelope_V` (unless explicitly revoked *and* re-encrypted forward).
  4. Update `manifest.json` (`active_key_version = V + 1`), recompute `integrity_tree.bin`, re-sign `manifest.sig`.
  5. Atomically swap container temp file via `fsync` + `rename`, then mark journal `COMMITTED`.
  6. If interrupted before step 5, recovery rolls back the incomplete staging container and preserves `V` intact.

## 5. User Authorization Code Security

- Never stored in plaintext; stored as `Argon2id(code, salt, m=65536 KiB, t=3, p=1)` verifier.
- Bound to `(account_id, operation_scope, container_id)`.
- Configurable TTL (`expires_at`) and progressive lockout (`max_attempts = 5`, exponential cooldown).
- Constant-time hash verification (`hmac.compare_digest` / `subtle::ConstantTimeEq`).
- Cannot decrypt without the authorized private key.
