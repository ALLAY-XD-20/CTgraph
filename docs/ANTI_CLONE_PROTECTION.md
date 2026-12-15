# TIME-SWAP Anti-Clone & Container Authenticity Protection

## Overview

The TIME-SWAP Anti-Clone Security Module prevents forged, modified, rolled-back, or untrusted `.CTgraph` containers from being accepted as genuine or passed to decryption/recovery.

## Implemented Controls (Requirements 1–15)

1. **Cryptographic Container Identity (No Filename Trust)**: Containers are identified exclusively by `(container_id, owner_fingerprint, manifest_sha256, integrity_root_sha256, active_key_version)`. Renaming a file never alters its identity or authorization.
2. **Offline Trusted Owner Signature Verification**: Owner Ed25519 signatures (`signatures/manifest.sig`) are verified offline against pinned `PublicKeyBundle`s stored in `ContainerIdentityRegistry`.
3. **Complete Manifest, Envelope & Per-Chunk Verification**:
   - Verifies `manifest.json` consistency with `public_key.bin` and `integrity_tree.bin` Merkle root.
   - Verifies every `key_envelopes/envelope_*.bin` recipient fingerprint, version, and revocation status.
   - Verifies every `encrypted_data/file_*/chunk_*.bin` SHA-256 leaf digest and `CTGK` binary header before accepting.
4. **Rollback Detection**: `ContainerIdentityRegistry` tracks `highest_seen_key_version`, `highest_seen_updated_at`, and `latest_manifest_sha256` per `container_id`, rejecting older versions even if validly signed by the owner in the past.
5. **Protected Registry**: Persisted atomically with an HMAC-SHA256 seal (`registry_hmac_sha256`) using a local `0600` seal key so silent tampering of the registry itself is detected.
6. **Non-Destructive Quarantine**: Untrusted, counterfeit, rolled-back, or malformed containers are copied into an isolated read-only (`0400`) quarantine directory with a `.quarantine.json` diagnostic receipt; the original container file is never modified during failed recovery.
7. **Sanitized Security Event Logging**: All authenticity checks, quarantine actions, and key pinning events are logged with automatic redaction of private keys, passwords, user codes, and plaintext fields.
8. **4-Way Classification**:
   - `genuine_original`: Passes all checks, matches trusted key & registered primary record.
   - `bit_for_bit_copy_of_genuine`: Passes all checks and matches an already-registered genuine container's exact file SHA-256 from a different file path.
   - `unauthorized_copy`: Signed by an untrusted/unknown key or unsigned when owner trust is required.
   - `modified_counterfeit`: Modified manifest, invalid signature, incorrect key envelope, corrupted chunk, malformed archive, or version rollback.
9. **Pre-Recovery Gate & Private Key Requirement**: Authenticity verification executes before recovery is accepted; even genuine containers cannot be decrypted without the authorized private key, and all recovered files must pass final SHA-256 verification.
