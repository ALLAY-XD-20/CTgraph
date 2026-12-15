# Backup and Recovery Operations Guide

## 1. Key Backup Policy
- Store `.priv.enc.json` (Argon2id-encrypted private key bundle) in at least two offline locations.
- Record key fingerprints alongside backups; distribute only `.pub.json` to encrypting clients and servers.
- Do not purge historical `key_envelopes/envelope_XXXX.bin` inside `.CTgraph` containers until all chunks bound to that `key_version` have been re-encrypted forward or retired.

## 2. Controlled Recovery Procedure
1. **Verify Structure & Signature** (Public-key-only mode):
   ```bash
   python3 -m timeswap_ctgraph.cli inspect vault.CTgraph --trusted-pub sender.pub.json
   ```
2. **Recover to Clean Destination** (Private-key mode):
   ```bash
   python3 -m timeswap_ctgraph.cli recover vault.CTgraph --out-dir ./recovered_out --priv-key owner.priv.enc.json --trusted-pub sender.pub.json
   ```
3. **Review Recovery Report**:
   - Confirm `success: true` and `verified_file_hashes: true`.
   - Inspect `reconstructed_chunks` (chunks repaired via Reed-Solomon parity) and `missing_chunks` / `corrupted_chunks`.
   - If `insufficient_parity_stripes` is non-empty, locate an uncorrupted replica of the missing stripe shards; encryption keys alone cannot regenerate lost entropy.
