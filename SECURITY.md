# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected cryptographic, authentication, or container-parsing vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `ALLAY-XD-20/CTgraph`) and include:
- Affected component (`ctgraph-core`, `timeswap-ctgraph`, `@timeswap/ctgraph`, `apps/web`, CLI, etc.).
- Steps or a minimal `.CTgraph` test case to reproduce the issue.
- Expected vs. observed security behavior.

## Security Guarantees & Non-Claims
- TIME-SWAP relies on standardized cryptography (`AES-256-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `X25519`, `ML-KEM-768`, `RSA-4096`, `Ed25519`, `HKDF-SHA256`, `Argon2id`) and Reed-Solomon `GF(2^8)` erasure coding.
- We do **not** claim zero vulnerabilities, immunity to compromised endpoints, or recovery when surviving shards fall below the mathematically defined `(k, m)` parity threshold.
