//! `.CTgraph` ZIP-compatible container serializer, parser, and ZIP-Slip / integrity validator.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Component, Path};

use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_chunk_key, derive_metadata_key, sign_manifest,
    verify_manifest_signature, wrap_dek_for_recipient, CipherAlgorithm, KemMode, KeyEnvelope,
    PrivateKeyBundle, PublicKeyBundle, SecretKey32,
};
use crate::erasure::{encode_parity_frame, encode_parity_stripe, ErasureConfig};
use crate::error::{CtgraphError, Result};

pub const CTGRAPH_MIMETYPE: &str = "application/vnd.timeswap.ctgraph+zip";
pub const CTGRAPH_FORMAT_VERSION: &str = "1.0";
const MAX_EXPANSION_RATIO: u64 = 20;
const MAX_CONTROL_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationPolicy {
    pub interval_seconds: u64,
    pub time_based_enabled: bool,
    pub event_based_enabled: bool,
    pub recovery_mode: String,
    pub key_versions_enabled: bool,
    pub audit_records_enabled: bool,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            interval_seconds: 900, // 15 minutes
            time_based_enabled: true,
            event_based_enabled: true,
            recovery_mode: "authenticated".into(),
            key_versions_enabled: true,
            audit_records_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: String,
    pub container_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub active_key_version: u32,
    pub cipher: String,
    pub cipher_id: u8,
    pub kem_mode: KemMode,
    pub chunk_size: usize,
    pub erasure_coding: ErasureConfig,
    pub recipient_fingerprint: String,
    pub signing_key_fingerprint: Option<String>,
    pub rotation_policy: RotationPolicy,
    pub file_count: usize,
    pub chunk_count: usize,
    pub parity_count: usize,
    pub integrity_root_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadataEntry {
    pub file_id: u32,
    pub relative_path: String,
    pub extension: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub chunk_count: u32,
    pub key_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCatalog {
    pub format_version: String,
    pub files: Vec<FileMetadataEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeRecord {
    pub stripe_id: u32,
    pub data_shards_k: usize,
    pub parity_shards_m: usize,
    pub shard_len: usize,
    pub chunk_refs: Vec<String>,
    pub original_lengths: Vec<usize>,
    pub parity_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationAuditRecord {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub from_version: Option<u32>,
    pub to_version: u32,
    pub reason: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryManifest {
    pub format_version: String,
    pub erasure_config: ErasureConfig,
    pub stripes: Vec<StripeRecord>,
    pub rotation_audit: Vec<RotationAuditRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityTree {
    pub format_version: String,
    pub entries: BTreeMap<String, String>,
    pub merkle_root_sha256: String,
}

impl IntegrityTree {
    pub fn from_entries(entries: BTreeMap<String, String>) -> Self {
        let mut leaves: Vec<[u8; 32]> = entries
            .iter()
            .map(|(k, v)| {
                let mut h = Sha256::new();
                h.update(b"CTGRAPH-LEAF-V1\x00");
                h.update(k.as_bytes());
                h.update(b"\x00");
                h.update(v.as_bytes());
                h.finalize().into()
            })
            .collect();
        if leaves.is_empty() {
            leaves.push(Sha256::digest(b"CTGRAPH-EMPTY-TREE").into());
        }
        while leaves.len() > 1 {
            let mut next = Vec::with_capacity((leaves.len() + 1) / 2);
            for pair in leaves.chunks(2) {
                let mut h = Sha256::new();
                h.update(b"CTGRAPH-NODE-V1\x00");
                h.update(pair[0]);
                h.update(if pair.len() == 2 { pair[1] } else { pair[0] });
                next.push(h.finalize().into());
            }
            leaves = next;
        }
        Self {
            format_version: CTGRAPH_FORMAT_VERSION.into(),
            entries,
            merkle_root_sha256: hex::encode(leaves[0]),
        }
    }
}

/// Validate any ZIP archive path against ZIP Slip, traversal, and strict `.CTgraph` schema rules.
pub fn validate_archive_entry_path(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('\0')
        || name.contains('\\')
        || name.starts_with('/')
        || name.contains("..")
        || name.contains(':')
    {
        return Err(CtgraphError::UnsafeArchivePath(name.to_string()));
    }

    let allowed = name == "mimetype"
        || name == "manifest.json"
        || name == "metadata.bin"
        || name == "public_key.bin"
        || name == "signatures/manifest.sig"
        || name == "recovery/recovery_manifest.bin"
        || name == "integrity/integrity_tree.bin"
        || is_envelope_path(name)
        || is_chunk_path(name)
        || is_parity_path(name);

    if !allowed {
        return Err(CtgraphError::UnsafeArchivePath(format!(
            "unexpected archive entry outside CTgraph schema: {name}"
        )));
    }
    Ok(())
}

fn is_digits(s: &str, min_len: usize) -> bool {
    s.len() >= min_len && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_envelope_path(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("key_envelopes/envelope_") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".bin") else {
        return false;
    };
    is_digits(num, 4)
}

fn is_parity_path(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("parity/parity_") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".bin") else {
        return false;
    };
    is_digits(num, 6)
}

fn is_chunk_path(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("encrypted_data/file_") else {
        return false;
    };
    let Some((file_part, chunk_part)) = rest.split_once("/chunk_") else {
        return false;
    };
    let Some(chunk_num) = chunk_part.strip_suffix(".bin") else {
        return false;
    };
    is_digits(file_part, 4) && is_digits(chunk_num, 6)
}

/// Sanitize a decrypted relative output path before writing inside `dest_dir`.
pub fn sanitize_relative_output_path(rel_path: &str) -> Result<std::path::PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') || rel_path.contains('\\') {
        return Err(CtgraphError::UnsafeArchivePath(rel_path.to_string()));
    }
    let p = Path::new(rel_path);
    let mut clean = std::path::PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            _ => return Err(CtgraphError::UnsafeArchivePath(rel_path.to_string())),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(CtgraphError::UnsafeArchivePath(rel_path.to_string()));
    }
    Ok(clean)
}

pub fn chunk_aad(
    container_id: &[u8; 16],
    key_version: u32,
    file_id: u32,
    chunk_index: u32,
    algo: CipherAlgorithm,
    plaintext_len: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(49);
    aad.extend_from_slice(b"CTGRAPH-CHUNK-V1\x00");
    aad.extend_from_slice(container_id);
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&file_id.to_be_bytes());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(algo as u8);
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad
}

pub fn metadata_aad(container_id: &[u8; 16], key_version: u32, algo: CipherAlgorithm) -> Vec<u8> {
    let mut aad = Vec::with_capacity(37);
    aad.extend_from_slice(b"CTGRAPH-META-V1\x00");
    aad.extend_from_slice(container_id);
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.push(algo as u8);
    aad
}

pub fn encode_chunk_frame(
    container_id: &[u8; 16],
    algo: CipherAlgorithm,
    dek: &SecretKey32,
    key_version: u32,
    file_id: u32,
    chunk_index: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let chunk_key = derive_chunk_key(dek, key_version, file_id, chunk_index, algo)?;
    let mut nonce = vec![0u8; algo.nonce_len()];
    OsRng.fill_bytes(&mut nonce);
    let plaintext_len = plaintext.len() as u32;
    let aad = chunk_aad(container_id, key_version, file_id, chunk_index, algo, plaintext_len);
    let ct_and_tag = aead_encrypt(algo, &chunk_key, &nonce, plaintext, &aad)?;

    let mut frame = Vec::with_capacity(23 + nonce.len() + ct_and_tag.len());
    frame.extend_from_slice(b"CTGK");
    frame.push(1);
    frame.push(algo as u8);
    frame.extend_from_slice(&key_version.to_be_bytes());
    frame.extend_from_slice(&file_id.to_be_bytes());
    frame.extend_from_slice(&chunk_index.to_be_bytes());
    frame.extend_from_slice(&plaintext_len.to_be_bytes());
    frame.push(nonce.len() as u8);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct_and_tag);
    Ok(frame)
}

#[derive(Debug)]
pub struct DecodedChunkFrame {
    pub algo: CipherAlgorithm,
    pub key_version: u32,
    pub file_id: u32,
    pub chunk_index: u32,
    pub plaintext_len: u32,
    pub nonce: Vec<u8>,
    pub ciphertext_and_tag: Vec<u8>,
}

pub fn parse_chunk_frame(raw: &[u8]) -> Result<DecodedChunkFrame> {
    if raw.len() < 23 || &raw[..4] != b"CTGK" || raw[4] != 1 {
        return Err(CtgraphError::MalformedContainer("invalid CTGK chunk header".into()));
    }
    let algo = CipherAlgorithm::from_id(raw[5])?;
    let key_version = u32::from_be_bytes(raw[6..10].try_into().unwrap());
    let file_id = u32::from_be_bytes(raw[10..14].try_into().unwrap());
    let chunk_index = u32::from_be_bytes(raw[14..18].try_into().unwrap());
    let plaintext_len = u32::from_be_bytes(raw[18..22].try_into().unwrap());
    let nonce_len = raw[22] as usize;
    if nonce_len != algo.nonce_len() || raw.len() != 23 + nonce_len + plaintext_len as usize + 16 {
        return Err(CtgraphError::MalformedContainer("chunk frame length mismatch".into()));
    }
    let nonce = raw[23..23 + nonce_len].to_vec();
    let ciphertext_and_tag = raw[23 + nonce_len..].to_vec();
    Ok(DecodedChunkFrame {
        algo,
        key_version,
        file_id,
        chunk_index,
        plaintext_len,
        nonce,
        ciphertext_and_tag,
    })
}

pub fn decrypt_chunk_frame(
    container_id: &[u8; 16],
    dek: &SecretKey32,
    frame: &DecodedChunkFrame,
) -> Result<Vec<u8>> {
    let chunk_key = derive_chunk_key(
        dek,
        frame.key_version,
        frame.file_id,
        frame.chunk_index,
        frame.algo,
    )?;
    let aad = chunk_aad(
        container_id,
        frame.key_version,
        frame.file_id,
        frame.chunk_index,
        frame.algo,
        frame.plaintext_len,
    );
    aead_decrypt(
        frame.algo,
        &chunk_key,
        &frame.nonce,
        &frame.ciphertext_and_tag,
        &aad,
    )
}

pub fn encode_metadata_frame(
    container_id: &[u8; 16],
    algo: CipherAlgorithm,
    dek: &SecretKey32,
    key_version: u32,
    catalog: &EncryptedCatalog,
) -> Result<Vec<u8>> {
    let meta_key = derive_metadata_key(dek, container_id, key_version)?;
    let mut nonce = vec![0u8; algo.nonce_len()];
    OsRng.fill_bytes(&mut nonce);
    let plaintext = serde_json::to_vec(catalog)?;
    let aad = metadata_aad(container_id, key_version, algo);
    let ct_and_tag = aead_encrypt(algo, &meta_key, &nonce, &plaintext, &aad)?;

    let mut frame = Vec::with_capacity(11 + nonce.len() + ct_and_tag.len());
    frame.extend_from_slice(b"CTGM");
    frame.push(1);
    frame.push(algo as u8);
    frame.extend_from_slice(&key_version.to_be_bytes());
    frame.push(nonce.len() as u8);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct_and_tag);
    Ok(frame)
}

pub fn decode_metadata_frame(
    container_id: &[u8; 16],
    dek: &SecretKey32,
    raw: &[u8],
) -> Result<(u32, EncryptedCatalog)> {
    if raw.len() < 11 + 16 || &raw[..4] != b"CTGM" || raw[4] != 1 {
        return Err(CtgraphError::MalformedContainer("invalid CTGM metadata frame".into()));
    }
    let algo = CipherAlgorithm::from_id(raw[5])?;
    let key_version = u32::from_be_bytes(raw[6..10].try_into().unwrap());
    let nonce_len = raw[10] as usize;
    if nonce_len != algo.nonce_len() || raw.len() < 11 + nonce_len + 16 {
        return Err(CtgraphError::MalformedContainer("invalid metadata frame size".into()));
    }
    let nonce = &raw[11..11 + nonce_len];
    let ct_and_tag = &raw[11 + nonce_len..];
    let meta_key = derive_metadata_key(dek, container_id, key_version)?;
    let aad = metadata_aad(container_id, key_version, algo);
    let pt = aead_decrypt(algo, &meta_key, nonce, ct_and_tag, &aad)?;
    let catalog: EncryptedCatalog = serde_json::from_slice(&pt)?;
    Ok((key_version, catalog))
}

/// Input specification for creating a `.CTgraph` container.
pub struct InputFileSpec {
    pub relative_path: String,
    pub disk_path: std::path::PathBuf,
}

/// Options for creating a `.CTgraph` container.
pub struct CreateContainerOptions {
    pub cipher: CipherAlgorithm,
    pub kem_mode: KemMode,
    pub chunk_size: usize,
    pub erasure: ErasureConfig,
    pub rotation_policy: RotationPolicy,
    pub user_code_policy_id: Option<String>,
}

impl Default for CreateContainerOptions {
    fn default() -> Self {
        Self {
            cipher: CipherAlgorithm::Aes256Gcm,
            kem_mode: KemMode::HybridX25519MlKem768,
            chunk_size: 1024 * 1024,
            erasure: ErasureConfig::default(),
            rotation_policy: RotationPolicy::default(),
            user_code_policy_id: None,
        }
    }
}

/// Create a `.CTgraph` container using ONLY the recipient's public key (plus optional sender signing key).
pub fn create_container(
    output_path: &Path,
    inputs: &[InputFileSpec],
    recipient_public: &PublicKeyBundle,
    sender_signing_key: Option<&PrivateKeyBundle>,
    options: &CreateContainerOptions,
) -> Result<Manifest> {
    options.erasure.validate()?;
    if options.chunk_size == 0 {
        return Err(CtgraphError::MalformedContainer("chunk_size must be > 0".into()));
    }

    let container_id = Uuid::new_v4();
    let container_id_bytes = *container_id.as_bytes();
    let key_version = 1u32;
    let dek = SecretKey32::random();

    let envelope = wrap_dek_for_recipient(
        &dek,
        recipient_public,
        &container_id_bytes,
        key_version,
        None,
        "initial",
        options.kem_mode,
        options.user_code_policy_id.clone(),
    )?;

    let mut integrity_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut chunk_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut file_meta: Vec<FileMetadataEntry> = Vec::new();
    let mut flat_chunks_for_erasure: Vec<(String, Vec<u8>)> = Vec::new();

    for (idx, spec) in inputs.iter().enumerate() {
        let file_id = (idx + 1) as u32;
        let clean_rel = sanitize_relative_output_path(&spec.relative_path)?;
        let ext = clean_rel
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        let mut f = File::open(&spec.disk_path)?;
        let fs_meta = f.metadata()?;
        let mut file_hasher = Sha256::new();
        let mut buf = vec![0u8; options.chunk_size];
        let mut chunk_idx = 0u32;
        let mut total_bytes = 0u64;

        loop {
            let n = read_full_chunk(&mut f, &mut buf)?;
            if n == 0 && chunk_idx > 0 {
                break;
            }
            chunk_idx += 1;
            let slice = &buf[..n];
            total_bytes += n as u64;
            file_hasher.update(slice);

            let frame = encode_chunk_frame(
                &container_id_bytes,
                options.cipher,
                &dek,
                key_version,
                file_id,
                chunk_idx,
                slice,
            )?;
            let entry_name = format!("encrypted_data/file_{file_id:04}/chunk_{chunk_idx:06}.bin");
            integrity_entries.insert(entry_name.clone(), hex::encode(Sha256::digest(&frame)));
            flat_chunks_for_erasure.push((entry_name.clone(), frame.clone()));
            chunk_entries.push((entry_name, frame));

            if n < options.chunk_size {
                break;
            }
        }

        let created_at = fs_meta
            .created()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        let modified_at = fs_meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());

        file_meta.push(FileMetadataEntry {
            file_id,
            relative_path: clean_rel.to_string_lossy().into_owned(),
            extension: ext,
            size_bytes: total_bytes,
            sha256_hex: hex::encode(file_hasher.finalize()),
            created_at,
            modified_at,
            chunk_count: chunk_idx,
            key_version,
        });
    }

    // Build Reed-Solomon stripes over chunk frames
    let mut parity_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut stripes: Vec<StripeRecord> = Vec::new();
    let mut parity_counter = 0u32;
    let k = options.erasure.data_shards;
    let m = options.erasure.parity_shards;

    for (stripe_idx, group) in flat_chunks_for_erasure.chunks(k).enumerate() {
        let mut data_shards: Vec<Vec<u8>> = group.iter().map(|(_, b)| b.clone()).collect();
        let mut chunk_refs: Vec<String> = group.iter().map(|(n, _)| n.clone()).collect();
        let mut original_lengths: Vec<usize> = data_shards.iter().map(|d| d.len()).collect();
        while data_shards.len() < k {
            data_shards.push(Vec::new());
            chunk_refs.push(String::new());
            original_lengths.push(0);
        }

        let (shard_len, parity_payloads) = encode_parity_stripe(options.erasure, &data_shards)?;
        let mut parity_refs = Vec::with_capacity(m);
        for (p_idx, payload) in parity_payloads.into_iter().enumerate() {
            parity_counter += 1;
            let p_name = format!("parity/parity_{parity_counter:06}.bin");
            let p_frame = encode_parity_frame(
                stripe_idx as u32,
                p_idx as u32,
                options.erasure,
                shard_len as u32,
                &payload,
            );
            integrity_entries.insert(p_name.clone(), hex::encode(Sha256::digest(&p_frame)));
            parity_refs.push(p_name.clone());
            parity_entries.push((p_name, p_frame));
        }

        stripes.push(StripeRecord {
            stripe_id: stripe_idx as u32,
            data_shards_k: k,
            parity_shards_m: m,
            shard_len,
            chunk_refs,
            original_lengths,
            parity_refs,
        });
    }

    let catalog = EncryptedCatalog {
        format_version: CTGRAPH_FORMAT_VERSION.into(),
        files: file_meta,
    };
    let metadata_bin = encode_metadata_frame(&container_id_bytes, options.cipher, &dek, key_version, &catalog)?;
    integrity_entries.insert("metadata.bin".into(), hex::encode(Sha256::digest(&metadata_bin)));

    let envelope_json = serde_json::to_vec_pretty(&envelope)?;
    let envelope_name = format!("key_envelopes/envelope_{key_version:04}.bin");
    integrity_entries.insert(envelope_name.clone(), hex::encode(Sha256::digest(&envelope_json)));

    let public_key_bin = serde_json::to_vec_pretty(recipient_public)?;
    integrity_entries.insert("public_key.bin".into(), hex::encode(Sha256::digest(&public_key_bin)));

    let rec_manifest = RecoveryManifest {
        format_version: CTGRAPH_FORMAT_VERSION.into(),
        erasure_config: options.erasure,
        stripes,
        rotation_audit: vec![RotationAuditRecord {
            event_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            from_version: None,
            to_version: key_version,
            reason: "initial".into(),
            status: "committed".into(),
        }],
    };
    let rec_bin = serde_json::to_vec_pretty(&rec_manifest)?;
    integrity_entries.insert(
        "recovery/recovery_manifest.bin".into(),
        hex::encode(Sha256::digest(&rec_bin)),
    );

    let integrity_tree = IntegrityTree::from_entries(integrity_entries);
    let integrity_bin = serde_json::to_vec_pretty(&integrity_tree)?;

    let now = Utc::now();
    let manifest = Manifest {
        format_version: CTGRAPH_FORMAT_VERSION.into(),
        container_id,
        created_at: now,
        updated_at: now,
        active_key_version: key_version,
        cipher: options.cipher.as_str().into(),
        cipher_id: options.cipher as u8,
        kem_mode: options.kem_mode,
        chunk_size: options.chunk_size,
        erasure_coding: options.erasure,
        recipient_fingerprint: recipient_public.fingerprint.clone(),
        signing_key_fingerprint: sender_signing_key.map(|s| s.fingerprint.clone()),
        rotation_policy: options.rotation_policy.clone(),
        file_count: catalog.files.len(),
        chunk_count: chunk_entries.len(),
        parity_count: parity_entries.len(),
        integrity_root_sha256: integrity_tree.merkle_root_sha256.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    let sig_doc = if let Some(signer) = sender_signing_key {
        let sig = sign_manifest(signer, &manifest_bytes, &manifest.integrity_root_sha256)?;
        serde_json::json!({
            "algorithm": "ed25519",
            "signer_fingerprint": signer.fingerprint,
            "signature_hex": hex::encode(sig),
        })
    } else {
        serde_json::json!({
            "algorithm": "unsigned",
            "signer_fingerprint": null,
            "signature_hex": null,
        })
    };
    let sig_bytes = serde_json::to_vec_pretty(&sig_doc)?;

    // Atomic write: temp file -> sync_all -> rename
    let tmp_path = output_path.with_extension("CTgraph.tmp");
    {
        let f = File::create(&tmp_path)?;
        let mut zip = ZipWriter::new(f);
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        zip.start_file("mimetype", stored)?;
        zip.write_all(CTGRAPH_MIMETYPE.as_bytes())?;

        zip.start_file("manifest.json", deflated)?;
        zip.write_all(&manifest_bytes)?;

        zip.start_file("metadata.bin", stored)?;
        zip.write_all(&metadata_bin)?;

        zip.start_file("public_key.bin", deflated)?;
        zip.write_all(&public_key_bin)?;

        zip.start_file(&envelope_name, deflated)?;
        zip.write_all(&envelope_json)?;

        for (name, data) in &chunk_entries {
            zip.start_file(name, stored)?;
            zip.write_all(data)?;
        }
        for (name, data) in &parity_entries {
            zip.start_file(name, stored)?;
            zip.write_all(data)?;
        }

        zip.start_file("signatures/manifest.sig", deflated)?;
        zip.write_all(&sig_bytes)?;

        zip.start_file("recovery/recovery_manifest.bin", deflated)?;
        zip.write_all(&rec_bin)?;

        zip.start_file("integrity/integrity_tree.bin", deflated)?;
        zip.write_all(&integrity_bin)?;

        let inner = zip.finish()?;
        inner.sync_all()?;
    }
    std::fs::rename(&tmp_path, output_path)?;
    Ok(manifest)
}

fn read_full_chunk<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// Public inspection report available without a private key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionReport {
    pub format_valid: bool,
    pub manifest: Manifest,
    pub public_key: PublicKeyBundle,
    pub signature_status: String,
    pub integrity_valid: bool,
    pub missing_entries: Vec<String>,
    pub corrupted_entries: Vec<String>,
    pub envelope_versions: Vec<u32>,
    pub access_mode: String,
}

/// Read and strictly validate all entries in a `.CTgraph` archive (ZIP-Slip & bomb guarded).
pub fn read_validated_archive<R: Read + Seek>(
    reader: R,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut archive = ZipArchive::new(reader)?;
    if archive.len() == 0 {
        return Err(CtgraphError::MalformedContainer("empty CTgraph archive".into()));
    }

    let mut seen = HashSet::new();
    let mut entries = BTreeMap::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_string();

        if i == 0 {
            if name != "mimetype" || entry.compression() != CompressionMethod::Stored {
                return Err(CtgraphError::MalformedContainer(
                    "first ZIP entry must be uncompressed 'mimetype'".into(),
                ));
            }
        }
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(CtgraphError::UnsafeArchivePath(format!(
                    "symlink entry forbidden: {name}"
                )));
            }
        }
        validate_archive_entry_path(&name)?;
        if !seen.insert(name.clone()) {
            return Err(CtgraphError::MalformedContainer(format!(
                "duplicate archive entry: {name}"
            )));
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size().max(1);
        if entry.compression() != CompressionMethod::Stored
            && declared_size / compressed_size > MAX_EXPANSION_RATIO
            && declared_size > 1024 * 1024
        {
            return Err(CtgraphError::MalformedContainer(format!(
                "ZIP bomb expansion ratio exceeded for {name}"
            )));
        }
        if !name.starts_with("encrypted_data/") && !name.starts_with("parity/")
            && declared_size > MAX_CONTROL_ENTRY_BYTES
        {
            return Err(CtgraphError::MalformedContainer(format!(
                "control entry too large: {name}"
            )));
        }

        let mut buf = Vec::with_capacity(declared_size.min(4 * 1024 * 1024) as usize);
        let mut limited = (&mut entry).take(declared_size.saturating_add(1024));
        limited.read_to_end(&mut buf)?;
        if buf.len() as u64 != declared_size {
            return Err(CtgraphError::MalformedContainer(format!(
                "entry size mismatch for {name}"
            )));
        }
        entries.insert(name, buf);
    }

    let mt = entries
        .get("mimetype")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing mimetype".into()))?;
    if mt != CTGRAPH_MIMETYPE.as_bytes() {
        return Err(CtgraphError::MalformedContainer("invalid CTgraph mimetype".into()));
    }

    Ok(entries)
}

/// Inspect and verify container structure, integrity tree, and Ed25519 signature using public keys only.
pub fn inspect_container(
    container_path: &Path,
    trusted_signer_public: Option<&PublicKeyBundle>,
) -> Result<InspectionReport> {
    let file = File::open(container_path)?;
    let entries = read_validated_archive(file)?;

    let manifest_bytes = entries
        .get("manifest.json")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing manifest.json".into()))?;
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)?;

    let pub_bytes = entries
        .get("public_key.bin")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing public_key.bin".into()))?;
    let public_key: PublicKeyBundle = serde_json::from_slice(pub_bytes)?;

    let tree_bytes = entries
        .get("integrity/integrity_tree.bin")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing integrity_tree.bin".into()))?;
    let tree: IntegrityTree = serde_json::from_slice(tree_bytes)?;

    let recomputed = IntegrityTree::from_entries(tree.entries.clone());
    let mut missing_entries = Vec::new();
    let mut corrupted_entries = Vec::new();

    if recomputed.merkle_root_sha256 != manifest.integrity_root_sha256
        || tree.merkle_root_sha256 != manifest.integrity_root_sha256
    {
        corrupted_entries.push("integrity/integrity_tree.bin".into());
    }

    for (path, expected_hash) in &tree.entries {
        match entries.get(path) {
            None => missing_entries.push(path.clone()),
            Some(data) => {
                let actual = hex::encode(Sha256::digest(data));
                if &actual != expected_hash {
                    corrupted_entries.push(path.clone());
                }
            }
        }
    }

    let sig_status = match entries.get("signatures/manifest.sig") {
        None => "missing".to_string(),
        Some(raw) => {
            let v: serde_json::Value = serde_json::from_slice(raw)?;
            let alg = v["algorithm"].as_str().unwrap_or("unknown");
            if alg == "unsigned" {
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

    let mut envelope_versions = Vec::new();
    for name in entries.keys() {
        if is_envelope_path(name) {
            let env: KeyEnvelope = serde_json::from_slice(&entries[name])?;
            envelope_versions.push(env.key_version);
        }
    }
    envelope_versions.sort_unstable();

    Ok(InspectionReport {
        format_valid: true,
        manifest,
        public_key,
        signature_status: sig_status,
        integrity_valid: missing_entries.is_empty() && corrupted_entries.is_empty(),
        missing_entries,
        corrupted_entries,
        envelope_versions,
        access_mode: "public-key-only".into(),
    })
}
