# TIME-SWAP & `.CTgraph` System Architecture

## 1. System Overview

TIME-SWAP is a cross-platform encrypted storage, versioned key management, and authenticated erasure-coded recovery ecosystem built around the `.CTgraph` container format.

### Core Design Principles

1. **Cryptographic Honesty**: Uses only standardized algorithms (`AES-256-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `Ed25519`, `X25519`, `ML-KEM-768`, `RSA-4096`, `HKDF-SHA256`, `Argon2id`, `SHA-256`). Does not claim to be unbreakable or vulnerability-free.
2. **Confidential Metadata**: File names, directory paths, extensions, timestamps, and permissions are encrypted inside `metadata.bin`. The outer ZIP central directory exposes only opaque `file_XXXX` and `chunk_XXXXXX` identifiers.
3. **Strict Access Separation**:
   - **Public-Key-Only / Main-Key-Only Mode**: Inspection, signature verification, integrity validation, and encryption *to* the key owner. Plaintext decryption is mathematically impossible without the private key.
   - **Private-Key Mode**: Unlocks authorized versioned key envelopes, authenticates chunks, decrypts content, and reconstructs original files into a non-destructive destination directory.
   - **User-Code Authorization**: Rate-limited, Argon2id-verified, time-expiring, operation-bound secondary gate that cannot bypass private-key cryptography.
4. **Hybrid Key Rotation**: Time-based (default: 15 minutes) and event-based (admin request, compromise, policy change, recovery rekeying) atomic key-version transitions with rollback journals and historical envelope retention.
5. **Authenticated Erasure Coding**: Reed-Solomon `GF(2^8)` parity over authenticated ciphertext frames. Missing or corrupted chunks are reconstructed only up to mathematically defined `(k, m)` thresholds (`m` parity shards tolerate up to `m` missing shards), and reconstructed chunks must pass AEAD authentication before plaintext output.
6. **Offline-First Resilience**: Local operation journals, transaction checkpoints, idempotent chunk transfers, and resumable sync queues ensure network loss never corrupts a container.

## 2. Layered Component Architecture

```
+------------------------------------------------------------------------+
|                         Applications & Clients                         |
|  Desktop (Tauri/Rust)  |  CLI  |  Web Dashboard  |  Mobile (iOS/And)   |
+------------------------------------------------------------------------+
|                       Language SDKs & Bindings                         |
|     Python SDK (OpenSSL 3.5 / FFI)   |   Node.js / TS SDK (N-API/WASM) |
+------------------------------------------------------------------------+
|                        Rust Core Engine (`ctgraph-core`)               |
|  - Container Parser & ZIP-Slip Guard    - Hybrid KEM & Envelope Engine |
|  - Streaming AEAD Chunk Processor       - Hybrid Rotation Engine       |
|  - Reed-Solomon GF(2^8) Erasure Coder   - Controlled Recovery Engine   |
|  - Merkle Integrity Tree & Ed25519 Sig  - Checkpoint & Sync Journal    |
+------------------------------------------------------------------------+
```

## 3. Repository Layout

- `crates/ctgraph-core/`: Primary Rust cryptographic, container, rotation, erasure coding, and recovery engine.
- `crates/ctgraph-ffi/`: C ABI shared library (`libctgraph_ffi`) for Python, Node.js, C/C++, Swift, and Kotlin integration.
- `crates/ctgraph-wasm/`: WebAssembly bindings for browser-side container inspection, verification, and client-side encryption.
- `crates/ctgraph-cli/`: Command-line interface (`ctgraph`) sharing `ctgraph-core`.
- `sdk/python/`: Python SDK (`timeswap_ctgraph`) with native OpenSSL 3.5.5 (`libcrypto.so.3`) backend and CLI entrypoint.
- `sdk/nodejs/`: TypeScript / Node.js SDK (`@timeswap/ctgraph`) with streaming container operations, REST client, and FFI/native crypto bridge.
- `apps/web/`: Security-hardened Web Dashboard & API server (client-side encryption support, CSP, CSRF, rate limiting, audit logs).
- `apps/desktop/`: Cross-platform Desktop Application (Tauri + Rust backend + shared secure UI).
- `apps/mobile/`: Android (Kotlin/JNI) and iOS (Swift/C-FFI) architecture and native wrapper modules.
- `tests/`: Cryptographic KATs, ZIP-Slip & malformed container fuzz tests, rotation/recovery fault-injection tests, cross-language vectors, and benchmarks.
- `docker/`, `.github/workflows/`, `scripts/`: Reproducible builds, SBOM generation, CI security checks, and deployment.

## 4. Data Flow

### Encryption & Container Creation
1. Load recipient public bundle (`public_key.bin`: Ed25519, X25519, ML-KEM-768, optional RSA-4096).
2. Generate random 256-bit `DEK` (`key_version = 1`).
3. Encapsulate `DEK` into `key_envelopes/envelope_0001.bin` via hybrid KEM (`X25519` + `ML-KEM-768` -> `HKDF-SHA256` -> KEK -> AEAD wrap).
4. Stream input files into fixed-size chunks (`chunk_size`, default 1 MiB). Derive per-chunk key `K_chunk = HKDF-SHA256(DEK, file_id || chunk_idx, info)`.
5. Encrypt each chunk with AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`, or `XChaCha20-Poly1305`) using unique 96/192-bit CSPRNG nonces and domain-separated AAD; emit `encrypted_data/file_XXXX/chunk_XXXXXX.bin`.
6. Compute Reed-Solomon `GF(2^8)` parity shards over padded ciphertext chunks in stripe groups; emit `parity/parity_XXXXXX.bin` plus parity integrity tags.
7. Encrypt original file catalog (`metadata.json`) into `metadata.bin`.
8. Build Merkle integrity tree (`integrity/integrity_tree.bin`), `recovery/recovery_manifest.bin`, and `manifest.json`.
9. Sign `manifest.json` + Merkle root with sender's Ed25519 signing key into `signatures/manifest.sig` (or record unsigned state if operating anonymously without signing key).
10. Write ZIP archive atomically (write temp file -> fsync -> rename) with `mimetype` stored uncompressed first.

### Controlled Recovery
1. Open `.CTgraph` with strict ZIP-Slip and structural validator.
2. Verify `mimetype`, `manifest.json` schema, and `integrity/integrity_tree.bin` / `signatures/manifest.sig`.
3. Evaluate access mode: abort decryption if only public key is present; verify private key ownership and optional rate-limited user code if configured.
4. Unlock required historical key envelope(s) (`envelope_XXXX.bin`) corresponding to each chunk's `key_version`.
5. Inventory surviving data chunks and parity shards; verify Reed-Solomon threshold (`surviving >= k`).
6. Reconstruct missing encrypted chunk frames from parity shards; validate SHA-256 and AEAD authentication tags on every reconstructed chunk.
7. Decrypt chunks and `metadata.bin` into a clean target directory (never overwriting existing files).
8. Verify final SHA-256 digests of every reconstructed file against `metadata.bin` and emit a detailed recovery report.
