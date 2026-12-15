//! Controlled 12-step authenticated recovery workflow for `.CTgraph` containers.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::anti_clone::{verify_container_authenticity, ContainerIdentityRegistry};
use crate::container::{
    decode_metadata_frame, decrypt_chunk_frame, parse_chunk_frame, read_validated_archive,
    sanitize_relative_output_path, IntegrityTree, Manifest, RecoveryManifest,
};
use crate::crypto::{
    unwrap_dek_with_private_key, verify_manifest_signature, KeyEnvelope, PrivateKeyBundle,
    PublicKeyBundle, SecretKey32, UserCodePolicy,
};
use crate::erasure::{decode_parity_frame, reconstruct_stripe, ErasureConfig};
use crate::error::{CtgraphError, Result};

/// Detailed diagnostic & outcome report emitted after every recovery attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub success: bool,
    pub container_id: String,
    pub signature_status: String,
    pub missing_chunks: Vec<String>,
    pub corrupted_chunks: Vec<String>,
    pub invalid_auth_tags: Vec<String>,
    pub missing_keys: Vec<u32>,
    pub reconstructed_chunks: Vec<String>,
    pub insufficient_parity_stripes: Vec<u32>,
    pub recovered_files: Vec<String>,
    pub verified_file_hashes: bool,
    pub error_detail: Option<String>,
}

/// Optional user authorization code check inputs.
pub struct UserCodeAuth<'a> {
    pub policy: &'a mut UserCodePolicy,
    pub account_id: &'a str,
    pub operation_scope: &'a str,
    pub candidate_code: &'a str,
}

/// Execute the 12-step controlled recovery workflow.
///
/// Security guarantees:
/// - Never decrypts with only a public key.
/// - Never bypasses AEAD authentication tags to inflate recovery percentages.
/// - Never overwrites pre-existing files at `output_dir`.
/// - Never declares success without verifying reconstructed file SHA-256 hashes.
pub fn recover_container(
    container_path: &Path,
    output_dir: &Path,
    private_key: Option<&PrivateKeyBundle>,
    trusted_signer_public: Option<&PublicKeyBundle>,
    user_code: Option<UserCodeAuth<'_>>,
) -> Result<RecoveryReport> {
    recover_container_authenticated(
        container_path,
        output_dir,
        private_key,
        trusted_signer_public,
        user_code,
        None,
        None,
    )
}

/// Controlled recovery gated by the Anti-Clone Security Module & Protected Registry.
pub fn recover_container_authenticated(
    container_path: &Path,
    output_dir: &Path,
    private_key: Option<&PrivateKeyBundle>,
    trusted_signer_public: Option<&PublicKeyBundle>,
    user_code: Option<UserCodeAuth<'_>>,
    registry: Option<&mut ContainerIdentityRegistry>,
    quarantine_dir: Option<&Path>,
) -> Result<RecoveryReport> {
    if registry.is_some() || quarantine_dir.is_some() {
        let keys: Vec<PublicKeyBundle> = trusted_signer_public.into_iter().cloned().collect();
        let auth_rep = verify_container_authenticity(
            container_path,
            registry,
            &keys,
            quarantine_dir,
            true,
        )?;
        if !auth_rep.authentic {
            if auth_rep.rollback_detected {
                return Err(CtgraphError::RollbackDetected(auth_rep.findings.join("; ")));
            }
            if auth_rep.quarantined {
                return Err(CtgraphError::Quarantined(auth_rep.findings.join("; ")));
            }
            return Err(CtgraphError::AuthenticityFailed(auth_rep.findings.join("; ")));
        }
    }

    // 1. Read and validate the CTgraph archive (ZIP Slip + bomb + allowlist)
    let file = File::open(container_path)?;
    let entries = read_validated_archive(file)?;

    // 2. Verify container format, manifest, and signature
    let manifest_bytes = entries
        .get("manifest.json")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing manifest.json".into()))?;
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)?;

    let tree_bytes = entries
        .get("integrity/integrity_tree.bin")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing integrity_tree.bin".into()))?;
    let tree: IntegrityTree = serde_json::from_slice(tree_bytes)?;

    let sig_status = match entries.get("signatures/manifest.sig") {
        None => "missing".to_string(),
        Some(raw) => {
            let v: serde_json::Value = serde_json::from_slice(raw)?;
            if v["algorithm"].as_str() == Some("unsigned") {
                "unsigned".to_string()
            } else if let Some(signer_pub) = trusted_signer_public {
                let sig_hex = v["signature_hex"].as_str().unwrap_or_default();
                let sig_bytes = hex::decode(sig_hex)
                    .map_err(|e| CtgraphError::SignatureInvalid(e.to_string()))?;
                verify_manifest_signature(
                    signer_pub,
                    manifest_bytes,
                    &manifest.integrity_root_sha256,
                    &sig_bytes,
                )?;
                "verified".to_string()
            } else {
                "signed-unverified-no-trusted-key".to_string()
            }
        }
    };

    // 3. Check user authorization (code + private key requirement)
    if let Some(auth) = user_code {
        auth.policy
            .verify(auth.account_id, auth.operation_scope, auth.candidate_code)?;
    }

    let priv_key = private_key.ok_or_else(|| {
        CtgraphError::AccessDenied(
            "private key required for decryption; public-key-only mode cannot decrypt".into(),
        )
    })?;

    // 4 & 5. Inventory chunks, check tree integrity, and locate required historical envelopes
    let rec_bytes = entries
        .get("recovery/recovery_manifest.bin")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing recovery_manifest.bin".into()))?;
    let rec_manifest: RecoveryManifest = serde_json::from_slice(rec_bytes)?;

    let mut missing_chunks = Vec::new();
    let mut corrupted_chunks = Vec::new();
    let mut invalid_auth_tags = Vec::new();
    let mut missing_keys = Vec::new();
    let mut reconstructed_chunks = Vec::new();
    let mut insufficient_parity_stripes = Vec::new();

    let mut valid_chunk_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for stripe in &rec_manifest.stripes {
        for chunk_ref in &stripe.chunk_refs {
            if chunk_ref.is_empty() {
                continue;
            }
            match entries.get(chunk_ref) {
                None => missing_chunks.push(chunk_ref.clone()),
                Some(raw) => {
                    if let Some(expected_hash) = tree.entries.get(chunk_ref) {
                        let actual = hex::encode(Sha256::digest(raw));
                        if &actual != expected_hash {
                            corrupted_chunks.push(chunk_ref.clone());
                            continue;
                        }
                    }
                    valid_chunk_bytes.insert(chunk_ref.clone(), raw.clone());
                }
            }
        }
    }

    // 6 & 7. Evaluate erasure-code recovery feasibility and reconstruct missing/corrupted chunks
    for stripe in &rec_manifest.stripes {
        let need_recovery = stripe
            .chunk_refs
            .iter()
            .any(|c| !c.is_empty() && !valid_chunk_bytes.contains_key(c));
        if !need_recovery {
            continue;
        }

        let cfg = ErasureConfig {
            data_shards: stripe.data_shards_k,
            parity_shards: stripe.parity_shards_m,
        };
        let mut shards: Vec<Option<Vec<u8>>> =
            Vec::with_capacity(cfg.data_shards + cfg.parity_shards);

        for c_ref in &stripe.chunk_refs {
            if c_ref.is_empty() {
                shards.push(Some(vec![0u8; stripe.shard_len]));
            } else {
                shards.push(valid_chunk_bytes.get(c_ref).cloned());
            }
        }
        for p_ref in &stripe.parity_refs {
            let p_shard = entries
                .get(p_ref)
                .and_then(|raw| decode_parity_frame(raw).ok())
                .map(|pf| pf.payload);
            shards.push(p_shard);
        }

        match reconstruct_stripe(cfg, stripe.shard_len, shards, &stripe.original_lengths) {
            Ok(recovered_data) => {
                for (idx, c_ref) in stripe.chunk_refs.iter().enumerate() {
                    if !c_ref.is_empty() && !valid_chunk_bytes.contains_key(c_ref) {
                        let candidate = recovered_data[idx].clone();
                        if let Some(expected_hash) = tree.entries.get(c_ref) {
                            let actual = hex::encode(Sha256::digest(&candidate));
                            if &actual != expected_hash {
                                corrupted_chunks.push(c_ref.clone());
                                continue;
                            }
                        }
                        valid_chunk_bytes.insert(c_ref.clone(), candidate);
                        reconstructed_chunks.push(c_ref.clone());
                    }
                }
            }
            Err(_) => {
                insufficient_parity_stripes.push(stripe.stripe_id);
            }
        }
    }

    if !insufficient_parity_stripes.is_empty() {
        return Err(CtgraphError::InsufficientRedundancy {
            required: rec_manifest.erasure_config.data_shards,
            available: 0,
        });
    }

    // Unlock historical key envelopes as needed
    let mut unlocked_deks: HashMap<u32, SecretKey32> = HashMap::new();
    let container_id_bytes = *manifest.container_id.as_bytes();
    let mut unlock_version = |ver: u32| -> Result<SecretKey32> {
        if let Some(k) = unlocked_deks.get(&ver) {
            return Ok(k.clone());
        }
        let env_path = format!("key_envelopes/envelope_{ver:04}.bin");
        let raw_env = entries.get(&env_path).ok_or_else(|| {
            missing_keys.push(ver);
            CtgraphError::KeyUnavailable(ver)
        })?;
        let env: KeyEnvelope = serde_json::from_slice(raw_env)?;
        let dek = unwrap_dek_with_private_key(&env, priv_key, &container_id_bytes)?;
        unlocked_deks.insert(ver, dek.clone());
        Ok(dek)
    };

    // Decrypt metadata.bin using its embedded key_version
    let meta_raw = entries
        .get("metadata.bin")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing metadata.bin".into()))?;
    if meta_raw.len() < 10 {
        return Err(CtgraphError::MalformedContainer("truncated metadata.bin".into()));
    }
    let meta_key_ver = u32::from_be_bytes(meta_raw[6..10].try_into().unwrap());
    let meta_dek = unlock_version(meta_key_ver)?;
    let (_, catalog) = decode_metadata_frame(&container_id_bytes, &meta_dek, meta_raw)?;

    // 8 & 9. Authenticate and decrypt every chunk
    let mut decrypted_files: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for fmeta in &catalog.files {
        let mut buf = Vec::with_capacity(fmeta.size_bytes as usize);
        for c_idx in 1..=fmeta.chunk_count {
            let chunk_name = format!(
                "encrypted_data/file_{:04}/chunk_{:06}.bin",
                fmeta.file_id, c_idx
            );
            let raw_chunk = valid_chunk_bytes.get(&chunk_name).ok_or_else(|| {
                CtgraphError::IntegrityFailed(format!("missing chunk {chunk_name}"))
            })?;
            let frame = parse_chunk_frame(raw_chunk)?;
            let dek = unlock_version(frame.key_version)?;
            match decrypt_chunk_frame(&container_id_bytes, &dek, &frame) {
                Ok(pt) => buf.extend_from_slice(&pt),
                Err(e) => {
                    invalid_auth_tags.push(chunk_name.clone());
                    return Err(e);
                }
            }
        }
        decrypted_files.insert(fmeta.file_id, buf);
    }

    // 10 & 11. Reconstruct directory tree non-destructively and verify final SHA-256 hashes
    std::fs::create_dir_all(output_dir)?;
    let mut recovered_files = Vec::with_capacity(catalog.files.len());
    let mut staged_writes: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(catalog.files.len());

    for fmeta in &catalog.files {
        let pt = decrypted_files
            .get(&fmeta.file_id)
            .ok_or_else(|| CtgraphError::IntegrityFailed("missing decrypted file data".into()))?;
        let actual_hash = hex::encode(Sha256::digest(pt));
        if actual_hash != fmeta.sha256_hex {
            return Err(CtgraphError::IntegrityFailed(format!(
                "final SHA-256 mismatch for {}: expected {}, got {}",
                fmeta.relative_path, fmeta.sha256_hex, actual_hash
            )));
        }

        let clean_rel = sanitize_relative_output_path(&fmeta.relative_path)?;
        let dest = output_dir.join(&clean_rel);
        if dest.exists() {
            return Err(CtgraphError::DestinationExists(
                dest.to_string_lossy().into_owned(),
            ));
        }
        staged_writes.push((dest, pt.clone()));
        recovered_files.push(clean_rel.to_string_lossy().into_owned());
    }

    for (dest, data) in staged_writes {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&dest)?;
        out.write_all(&data)?;
        out.sync_all()?;
    }

    // 12. Emit recovery report
    Ok(RecoveryReport {
        success: true,
        container_id: manifest.container_id.to_string(),
        signature_status: sig_status,
        missing_chunks,
        corrupted_chunks,
        invalid_auth_tags,
        missing_keys,
        reconstructed_chunks,
        insufficient_parity_stripes,
        recovered_files,
        verified_file_hashes: true,
        error_detail: None,
    })
}
