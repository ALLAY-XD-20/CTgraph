# TIME-SWAP Security Audit & Verification Checklist

- [x] Standardized ciphers only (`AES-256-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`).
- [x] Post-quantum hybrid KEM (`X25519` + `ML-KEM-768`) + `HKDF-SHA256` + `Ed25519` + legacy `RSA-4096`.
- [x] No plaintext private keys stored inside `.CTgraph` containers or configuration files.
- [x] ZIP Slip, absolute path, backslash, NUL byte, symlink, duplicate entry, and ZIP bomb protections enforced before extraction.
- [x] Original filenames/paths encrypted in `metadata.bin`; outer ZIP uses opaque `file_XXXX/chunk_XXXXXX.bin`.
- [x] Public-key-only mode strictly separated from private-key decryption.
- [x] User authorization code Argon2id-hashed, expiring, operation-bound, rate-limited, and unable to bypass private key.
- [x] Hybrid rotation retains historical envelopes (`envelope_XXXX.bin`) and supports atomic WAL rollback.
- [x] Reed-Solomon `GF(2^8)` recovery verifies SHA-256 + AEAD tags before accepting reconstructed chunks.
- [x] Recovery never silently overwrites pre-existing files at destination.
- [x] Web dashboard enforces CSP, CSRF, `HttpOnly`/`SameSite=Strict`, rate limits, HTML escaping, and secret redaction.
- [ ] Independent third-party cryptographic code audit (recommended before production release).
- [ ] Formal verification of `ctgraph-core` rotation state machine transitions (e.g., TLA+ / Kani).
- [ ] External penetration test & hardware token / HSM integration audit.

> **Disclaimer**: TIME-SWAP implements verifiable cryptographic and structural defenses, and does not claim zero vulnerabilities or unbreakability.
