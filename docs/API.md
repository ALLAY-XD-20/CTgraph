# TIME-SWAP API Documentation

## 1. Python SDK (`timeswap_ctgraph`)
- `generate_identity_keypair(key_id, include_rsa4096=False) -> (PublicKeyBundle, PrivateKeyBundle)`
- `protect_private_key_bundle(private, passphrase) -> bytes` / `unlock_private_key_bundle(data, passphrase) -> PrivateKeyBundle`
- `create_container(output_path, files, recipient_public, sender_signing_key=None, options=None) -> dict`
- `inspect_container(container_path, trusted_signer_public=None) -> dict`
- `recover_container(container_path, output_dir, private_key=None, trusted_signer_public=None, user_code_policy=None, ...) -> RecoveryReport`
- `rotate_container_key(container_path, journal_path, recipient_public, sender_signing_key=None, reason=...) -> dict`
- `rollback_incomplete_rotation(container_path, journal_path) -> dict | None`
- `revoke_key_version(container_path, key_version, sender_signing_key=None) -> None`
- `resumable_chunk_sync(journal, journal_path, chunks, transport_put, ignore_backoff=False) -> dict`

## 2. Rust Core (`ctgraph-core`) & C FFI (`ctgraph-ffi`)
See `crates/ctgraph-core/src/lib.rs` and `crates/ctgraph-ffi/include/ctgraph_ffi.h`.

## 3. Web Dashboard HTTP/JSON API (`apps/web/server.py`)
- `GET /api/health` — Health & TLS status
- `POST /api/auth/register` — Account registration (Argon2id password hash, rate-limited)
- `POST /api/auth/login` — Rate-limited authentication; issues `HttpOnly; SameSite=Strict` session cookie + `csrf_token`
- `POST /api/auth/logout` — Requires valid session + `X-CSRF-Token`
- `GET /api/dashboard` — Returns public keys, devices, container statuses, and redacted audit logs
- `POST /api/keys` — Register a `PublicKeyBundle` (rejects private key fields)
- `POST /api/devices` — Register a client device
- `POST /api/containers/inspect` — Public-key-only container verification & registration
- `PUT /api/containers/<container_id>/chunks` — Idempotent chunk upload with `X-Chunk-Sha256` verification
