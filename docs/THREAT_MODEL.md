# TIME-SWAP & `.CTgraph` Threat Model

## 1. Scope & Assets

### Protected Assets
- **Plaintext File Contents & Metadata**: Original filenames, directory hierarchy, file extensions, sizes, timestamps, and file payloads.
- **Cryptographic Secrets**: Private keys (`Ed25519`, `X25519`, `ML-KEM-768`, `RSA-4096`), master keys, per-container DEKs, per-chunk keys, and user authorization codes.
- **Container Integrity & Authenticity**: `manifest.json`, `integrity_tree.bin`, `key_envelopes/*`, encrypted chunks, parity blocks, and rotation audit trail.
- **Availability & Recoverability**: Ability to reconstruct lost/corrupted chunks within `(k, m)` Reed-Solomon bounds and decrypt historical versions after key rotations.

## 2. Threat Actors

1. **Passive Storage / Cloud Adversary**: Reads stored `.CTgraph` containers, central directories, or network traffic.
2. **Active Storage / MITM Tamperer**: Modifies, truncates, reorders, injects, or deletes chunks, manifests, key envelopes, or parity shards.
3. **Malicious Container Creator (Parser Attacker)**: Supplies crafted `.CTgraph` files with path traversal (`../`), ZIP bombs, duplicate ZIP entries, truncated headers, or forged metadata.
4. **Public-Key-Only / Unauthorized Insider**: Possesses the recipient's public key and/or a leaked/guessed user authorization code without the private key.
5. **Quantum-Capable Harvest-Now-Decrypt-Later Adversary**: Records ciphertext today for future cryptanalysis against classical public-key exchanges.
6. **Brute-Force / Credential-Stuffing Web Attacker**: Attacks user authorization codes, login endpoints, or session cookies.

## 3. Threats, Mitigations, and Residual Risks

| ID | Threat | Mitigation | Verification | Residual Risk |
|---|---|---|---|---|
| T1 | **ZIP Slip / Path Traversal** during inspection or extraction | Strict archive member allowlist; reject `..`, leading `/`, `\`, NUL bytes, control chars, drive prefixes, symlinks; decrypt paths only from authenticated `metadata.bin` and canonicalize inside target root. | Fuzz & malformed ZIP tests (`test_security_zip_slip`). | Host OS symlink races outside container boundary if target dir is shared with untrusted local users. |
| T2 | **Filename & Directory Leakage** via ZIP Central Directory | Outer ZIP stores opaque `file_0001/chunk_000001.bin`; real names/paths live exclusively in AEAD-encrypted `metadata.bin`. | Container inspection tests verify no plaintext filenames appear in ZIP namelist. | File count, total padded chunk count, and approximate size remain observable from ZIP structure. |
| T3 | **Metadata Spoofing / Rollback** | `manifest.json` + Merkle root signed with Ed25519 (`manifest.sig`); AEAD AAD binds `container_id`, `key_version`, `file_id`, `chunk_idx`. | Tamper tests modify `manifest.json`, `key_version`, and `chunk_idx` and assert rejection. | Unsigned containers (when user opts out of sender signing) rely on AEAD tag authenticity under the recipient's key rather than sender non-repudiation. |
| T4 | **Harvest-Now-Decrypt-Later (Quantum)** | Hybrid KEM combines `X25519` + `ML-KEM-768` via `HKDF-SHA256`; both secrets are required to derive KEK. | Cross-language KATs & OpenSSL 3.5 `ML-KEM-768` tests. | Legacy `RSA-4096`-only envelopes do not provide post-quantum confidentiality and are marked legacy-only. |
| T5 | **Unauthorized Decryption via Public Key or User Code** | Public key can only encapsulate, verify signatures, and inspect public manifest. User code is Argon2id-hashed, rate-limited, and acts as an additional gate—never replacing the private key. | Negative tests confirm public key + valid user code still fail envelope unwrap. | If an attacker compromises both the encrypted private key file and its passphrase, data under that key is exposed. |
| T6 | **Silent Corruption / Unauthenticated Recovery** | Reconstructed Reed-Solomon chunks are hashed (Merkle tree) and AEAD-authenticated before plaintext output; partially corrupted outputs never replace original files. | Corruption & missing-chunk recovery tests assert authentication failure rejection. | If `missing_shards > m`, recovery fails deterministically; cryptographic keys cannot invent lost data beyond `(k, m)` redundancy. |
| T7 | **Key Rotation Data Loss / Partial Transaction** | Atomic staging + write-ahead rotation journal + historical `envelope_XXXX.bin` retention. Incomplete rotations roll back safely without deleting active DEKs. | Interrupted rotation tests simulate crash mid-commit and verify recovery of old and new versions. | Premature manual purge of historical envelopes renders chunks bound to purged versions permanently undecryptable. |
| T8 | **ZIP Bomb / Resource Exhaustion** | Streaming chunked I/O, bounded memory buffers, strict uncompressed-to-compressed ratio limit and max entry size caps. | Resource exhaustion tests supply high-ratio deflate payloads and oversized manifests. | Large legitimate containers still consume disk proportional to `(k + m)/k` storage overhead. |
| T9 | **Web Dashboard Attacks (XSS, CSRF, Brute Force, Secret Logging)** | Strict CSP (`default-src 'self'`), CSRF tokens, `HttpOnly`/`SameSite=Strict` sessions, per-account/IP rate limiting, HTML escaping, client-side WebCrypto option, zero secret logging. | Web security integration tests verify headers, CSRF enforcement, rate-limit lockout, and log redaction. | Compromise of the user's browser extension environment can still observe plaintext before client-side encryption. |

## 4. Non-Claims

TIME-SWAP does **not** claim zero vulnerabilities, immunity to endpoint malware/keyloggers, or recovery of data when surviving chunks fall below the mathematically defined Reed-Solomon threshold.
