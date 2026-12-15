# TIME-SWAP & `.CTgraph` Ecosystem

TIME-SWAP is a cross-platform encrypted storage, hybrid key rotation, and authenticated Reed-Solomon recovery ecosystem built around the ZIP-compatible `.CTgraph` container format.

## Components
- `crates/ctgraph-core`: Rust core cryptographic, container, hybrid rotation, erasure coding, recovery, and offline-sync engine.
- `crates/ctgraph-ffi`: C ABI shared/static library (`libctgraph_ffi`) for C/C++, mobile, and language bindings.
- `crates/ctgraph-wasm`: WebAssembly module for browser-side public inspection and verification.
- `crates/ctgraph-cli`: Rust CLI (`ctgraph`).
- `sdk/python`: Python SDK (`timeswap_ctgraph`) powered by OpenSSL 3.5 (`libcrypto.so.3` with native ML-KEM-768, X25519, Ed25519, AES-256-GCM, ChaCha20-Poly1305, Argon2id) + CLI (`ctgraph-py`).
- `sdk/nodejs`: TypeScript / Node.js SDK (`@timeswap/ctgraph`).
- `apps/web`: Security-hardened Web Dashboard & REST API server (CSP, CSRF, rate limiting, `HttpOnly`/`SameSite=Strict`, zero secret logging, browser WebCrypto client-side encryption).
- `apps/desktop`: Tauri + Rust cross-platform desktop app (Windows 10/11, Linux, macOS).
- `apps/mobile`: Android (Kotlin/JNI) and iOS (Swift/C-FFI) native bridge modules.
- `docs/`: Architecture, threat model, `.CTgraph` specification, cryptographic design, API docs, audit checklist, and recovery guide.

## Quick Verification (Python SDK & Web Server)
```bash
PYTHONPATH=sdk/python python3 -m unittest discover -s tests -p "test_*.py" -v
PYTHONPATH=sdk/python python3 tests/benchmark.py
```

## Security Notice
TIME-SWAP uses established cryptographic standards and does not claim to be unbreakable or vulnerability-free. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/SECURITY_AUDIT_CHECKLIST.md](docs/SECURITY_AUDIT_CHECKLIST.md).
