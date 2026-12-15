//! TIME-SWAP Anti-Clone and Container Authenticity Protection Module.
//!
//! Enforces cryptographic container identity (never relying on filenames),
//! offline Ed25519 owner signature verification against trusted public keys,
//! manifest/envelope/per-chunk verification, HMAC-sealed registry rollback
//! detection, non-destructive quarantine, sanitized security event logging,
//! and 4-way classification.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::container::{
    parse_chunk_frame, read_validated_archive, IntegrityTree, Manifest,
};
use crate::crypto::{verify_manifest_signature, KeyEnvelope, PublicKeyBundle};
use crate::error::{CtgraphError, Result};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticityClassification {
    GenuineOriginal,
    BitForBitCopyOfGenuine,
    UnauthorizedCopy,
    ModifiedCounterfeit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticityReport {
    pub authentic: bool,
    pub classification: AuthenticityClassification,
    pub container_id: Option<String>,
    pub owner_fingerprint: Option<String>,
    pub file_sha256: String,
    pub manifest_sha256: Option<String>,
    pub integrity_root_sha256: Option<String>,
    pub active_key_version: Option<u32>,
    pub signature_valid: bool,
    pub manifest_valid: bool,
    pub key_envelopes_valid: bool,
    pub chunks_valid: bool,
    pub rollback_detected: bool,
    pub quarantined: bool,
    pub quarantine_path: Option<String>,
    pub findings: Vec<String>,
    pub corrupted_chunks: Vec<String>,
    pub invalid_envelopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredContainerRecord {
    pub container_id: String,
    pub owner_fingerprint: String,
    pub primary_path: String,
    pub highest_seen_key_version: u32,
    pub highest_seen_updated_at: DateTime<Utc>,
    pub latest_manifest_sha256: String,
    pub latest_integrity_root_sha256: String,
    pub known_genuine_file_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub timestamp: DateTime<Utc>,
    pub source_path: String,
    pub quarantine_copy_path: Option<String>,
    pub file_sha256: String,
    pub container_id: Option<String>,
    pub classification: AuthenticityClassification,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventRecord {
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryPayload {
    format_version: u32,
    trusted_public_keys: BTreeMap<String, PublicKeyBundle>,
    containers: BTreeMap<String, RegisteredContainerRecord>,
    quarantined: Vec<QuarantineRecord>,
    security_events: Vec<SecurityEventRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedRegistryFile {
    payload: RegistryPayload,
    registry_hmac_sha256: String,
}

/// Protected, HMAC-sealed container identity registry.
pub struct ContainerIdentityRegistry {
    path: PathBuf,
    hmac_key: [u8; 32],
    payload: RegistryPayload,
}

impl ContainerIdentityRegistry {
    pub fn open_or_create(path: &Path, explicit_hmac_key: Option<[u8; 32]>) -> Result<Self> {
        let hmac_key = match explicit_hmac_key {
            Some(k) => k,
            None => load_or_create_seal_key(path)?,
        };
        if path.exists() {
            let raw = std::fs::read(path)?;
            let sealed: SealedRegistryFile = serde_json::from_slice(&raw)?;
            let expected = compute_registry_hmac(&hmac_key, &sealed.payload)?;
            if !bool::from(
                sealed
                    .registry_hmac_sha256
                    .as_bytes()
                    .ct_eq(expected.as_bytes()),
            ) {
                return Err(CtgraphError::AuthenticityFailed(
                    "container identity registry integrity seal invalid".into(),
                ));
            }
            Ok(Self {
                path: path.to_path_buf(),
                hmac_key,
                payload: sealed.payload,
            })
        } else {
            let reg = Self {
                path: path.to_path_buf(),
                hmac_key,
                payload: RegistryPayload {
                    format_version: 1,
                    trusted_public_keys: BTreeMap::new(),
                    containers: BTreeMap::new(),
                    quarantined: Vec::new(),
                    security_events: Vec::new(),
                },
            };
            reg.save()?;
            Ok(reg)
        }
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let hmac_hex = compute_registry_hmac(&self.hmac_key, &self.payload)?;
        let sealed = SealedRegistryFile {
            payload: self.payload.clone(),
            registry_hmac_sha256: hmac_hex,
        };
        let bytes = serde_json::to_vec_pretty(&sealed)?;
        let tmp = self.path.with_extension("reg.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(tmp, &self.path)?;
        Ok(())
    }

    pub fn trust_public_key(&mut self, pub_key: PublicKeyBundle) -> Result<()> {
        let fp = pub_key.fingerprint.clone();
        let kid = pub_key.key_id.clone();
        self.payload.trusted_public_keys.insert(fp.clone(), pub_key);
        self.record_event(
            "trusted_key_pinned",
            serde_json::json!({ "fingerprint": fp, "key_id": kid }),
        );
        self.save()
    }

    pub fn register_genuine_container(
        &mut self,
        container_path: &Path,
        report: &AuthenticityReport,
        updated_at: DateTime<Utc>,
    ) -> Result<()> {
        if !report.authentic {
            return Err(CtgraphError::AuthenticityFailed(
                "cannot register unverified or counterfeit container".into(),
            ));
        }
        let cid = report
            .container_id
            .clone()
            .ok_or_else(|| CtgraphError::AuthenticityFailed("missing container_id".into()))?;
        let owner_fp = report
            .owner_fingerprint
            .clone()
            .ok_or_else(|| CtgraphError::AuthenticityFailed("missing owner_fingerprint".into()))?;
        let norm_path = std::fs::canonicalize(container_path)
            .unwrap_or_else(|_| container_path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let key_ver = report.active_key_version.unwrap_or(1);
        let man_sha = report.manifest_sha256.clone().unwrap_or_default();
        let root_sha = report.integrity_root_sha256.clone().unwrap_or_default();

        match self.payload.containers.get_mut(&cid) {
            Some(rec) => {
                rec.highest_seen_key_version = rec.highest_seen_key_version.max(key_ver);
                if updated_at >= rec.highest_seen_updated_at {
                    rec.highest_seen_updated_at = updated_at;
                    rec.latest_manifest_sha256 = man_sha;
                    rec.latest_integrity_root_sha256 = root_sha;
                }
                if !rec.known_genuine_file_hashes.contains(&report.file_sha256) {
                    rec.known_genuine_file_hashes.push(report.file_sha256.clone());
                }
            }
            None => {
                self.payload.containers.insert(
                    cid.clone(),
                    RegisteredContainerRecord {
                        container_id: cid.clone(),
                        owner_fingerprint: owner_fp.clone(),
                        primary_path: norm_path,
                        highest_seen_key_version: key_ver,
                        highest_seen_updated_at: updated_at,
                        latest_manifest_sha256: man_sha,
                        latest_integrity_root_sha256: root_sha,
                        known_genuine_file_hashes: vec![report.file_sha256.clone()],
                    },
                );
            }
        }
        self.record_event(
            "container_registered",
            serde_json::json!({
                "container_id": cid,
                "owner_fingerprint": owner_fp,
                "key_version": key_ver
            }),
        );
        self.save()
    }

    pub fn record_event(&mut self, event_type: &str, detail: serde_json::Value) {
        self.payload.security_events.push(SecurityEventRecord {
            timestamp: Utc::now(),
            event_type: event_type.to_string(),
            detail: sanitize_json(detail),
        });
    }

    pub fn security_events(&self) -> &[SecurityEventRecord] {
        &self.payload.security_events
    }
}

fn load_or_create_seal_key(reg_path: &Path) -> Result<[u8; 32]> {
    let key_path = reg_path.with_extension("reg.seal.key");
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    let mut f = File::create(&key_path)?;
    f.write_all(&k)?;
    f.sync_all()?;
    Ok(k)
}

fn compute_registry_hmac(key: &[u8; 32], payload: &RegistryPayload) -> Result<String> {
    let canonical = serde_json::to_vec(payload)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    mac.update(b"CTGRAPH-REGISTRY-V1\x00");
    mac.update(&canonical);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn sanitize_json(val: serde_json::Value) -> serde_json::Value {
    const FORBIDDEN: &[&str] = &[
        "private_key",
        "passphrase",
        "password",
        "user_code",
        "ed25519_seed_b64",
        "x25519_secret_b64",
        "mlkem768_dk_b64",
        "rsa4096_pkcs8_pem",
        "dek",
        "plaintext",
        "secret",
    ];
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if FORBIDDEN.contains(&k.to_lowercase().as_str()) {
                    out.insert(k, serde_json::Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k, sanitize_json(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sanitize_json).collect())
        }
        other => other,
    }
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Non-destructively copy an untrusted/counterfeit/malformed container into `quarantine_dir`.
pub fn quarantine_container(
    container_path: &Path,
    quarantine_dir: &Path,
    report: &mut AuthenticityReport,
    registry: Option<&mut ContainerIdentityRegistry>,
) -> Result<PathBuf> {
    std::fs::create_dir_all(quarantine_dir)?;
    let raw_name = container_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("container.CTgraph");
    let safe_name: String = raw_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' { c } else { '_' })
        .take(64)
        .collect();
    let q_file = quarantine_dir.join(format!("{}_{}.quarantined", &report.file_sha256[..16], safe_name));
    std::fs::copy(container_path, &q_file)?;

    report.quarantined = true;
    report.quarantine_path = Some(q_file.to_string_lossy().into_owned());
    let receipt = q_file.with_extension("quarantine.json");
    std::fs::write(&receipt, serde_json::to_vec_pretty(report)?)?;

    if let Some(reg) = registry {
        let rec = QuarantineRecord {
            timestamp: Utc::now(),
            source_path: container_path.to_string_lossy().into_owned(),
            quarantine_copy_path: report.quarantine_path.clone(),
            file_sha256: report.file_sha256.clone(),
            container_id: report.container_id.clone(),
            classification: report.classification,
            findings: report.findings.clone(),
        };
        reg.payload.quarantined.push(rec.clone());
        reg.record_event("container_quarantined", serde_json::to_value(rec)?);
        reg.save()?;
    }
    Ok(q_file)
}

/// Verify complete cryptographic identity & anti-clone properties before recovery.
pub fn verify_container_authenticity(
    container_path: &Path,
    mut registry: Option<&mut ContainerIdentityRegistry>,
    trusted_keys: &[PublicKeyBundle],
    quarantine_dir: Option<&Path>,
    allow_erasure_repair: bool,
) -> Result<AuthenticityReport> {
    let file_hash = file_sha256(container_path)?;
    let mut trusted_map: HashMap<String, PublicKeyBundle> = HashMap::new();
    if let Some(ref reg) = registry {
        for (fp, pk) in &reg.payload.trusted_public_keys {
            trusted_map.insert(fp.clone(), pk.clone());
        }
    }
    for pk in trusted_keys {
        trusted_map.insert(pk.fingerprint.clone(), pk.clone());
    }

    let mut findings = Vec::new();
    let mut corrupted_chunks = Vec::new();
    let mut invalid_envelopes = Vec::new();

    let file = File::open(container_path)?;
    let entries = match read_validated_archive(file) {
        Ok(e) => e,
        Err(e) => {
            findings.push(format!("malformed_container: {e}"));
            let mut rep = AuthenticityReport {
                authentic: false,
                classification: AuthenticityClassification::ModifiedCounterfeit,
                container_id: None,
                owner_fingerprint: None,
                file_sha256: file_hash,
                manifest_sha256: None,
                integrity_root_sha256: None,
                active_key_version: None,
                signature_valid: false,
                manifest_valid: false,
                key_envelopes_valid: false,
                chunks_valid: false,
                rollback_detected: false,
                quarantined: false,
                quarantine_path: None,
                findings,
                corrupted_chunks,
                invalid_envelopes,
            };
            if let Some(qdir) = quarantine_dir {
                quarantine_container(container_path, qdir, &mut rep, registry)?;
            }
            return Ok(rep);
        }
    };

    let manifest_bytes = entries
        .get("manifest.json")
        .ok_or_else(|| CtgraphError::MalformedContainer("missing manifest.json".into()))?;
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)?;
    let manifest_sha = hex::encode(Sha256::digest(manifest_bytes));
    let cid = manifest.container_id.to_string();
    let pub_key: PublicKeyBundle = serde_json::from_slice(
        entries
            .get("public_key.bin")
            .ok_or_else(|| CtgraphError::MalformedContainer("missing public_key.bin".into()))?,
    )?;
    let tree: IntegrityTree = serde_json::from_slice(
        entries
            .get("integrity/integrity_tree.bin")
            .ok_or_else(|| CtgraphError::MalformedContainer("missing integrity_tree.bin".into()))?,
    )?;

    let mut manifest_valid = true;
    if pub_key.fingerprint != manifest.recipient_fingerprint {
        manifest_valid = false;
        findings.push("modified_manifest: public_key.bin fingerprint mismatch".into());
    }
    let recomputed = IntegrityTree::from_entries(tree.entries.clone());
    if recomputed.merkle_root_sha256 != manifest.integrity_root_sha256
        || tree.merkle_root_sha256 != manifest.integrity_root_sha256
    {
        manifest_valid = false;
        findings.push("modified_manifest: integrity_tree Merkle root mismatch".into());
    }

    let mut signature_valid = false;
    let mut untrusted_signer = false;
    let mut owner_fp: Option<String> = None;
    if let Some(sig_raw) = entries.get("signatures/manifest.sig") {
        let sig_val: serde_json::Value = serde_json::from_slice(sig_raw)?;
        let alg = sig_val["algorithm"].as_str().unwrap_or("");
        let sfp = sig_val["signer_fingerprint"].as_str();
        let shex = sig_val["signature_hex"].as_str();
        owner_fp = sfp.map(|s| s.to_string());
        if alg != "ed25519" || sfp.is_none() || shex.is_none() {
            untrusted_signer = true;
            findings.push("invalid_signature: unsigned or malformed signature".into());
        } else if let Some(trusted_pk) = trusted_map.get(sfp.unwrap()) {
            let sig_bytes = hex::decode(shex.unwrap()).unwrap_or_default();
            match verify_manifest_signature(
                trusted_pk,
                manifest_bytes,
                &manifest.integrity_root_sha256,
                &sig_bytes,
            ) {
                Ok(()) => signature_valid = true,
                Err(e) => findings.push(format!("invalid_signature: {e}")),
            }
        } else {
            untrusted_signer = true;
            findings.push(format!("unauthorized_signer: {} is not trusted", sfp.unwrap()));
        }
    } else {
        untrusted_signer = true;
        findings.push("invalid_signature: missing manifest.sig".into());
    }

    let mut key_envelopes_valid = true;
    let mut found_active = false;
    for (name, data) in &entries {
        if name.starts_with("key_envelopes/envelope_") && name.ends_with(".bin") {
            match serde_json::from_slice::<KeyEnvelope>(data) {
                Ok(env) => {
                    if env.recipient_fingerprint != manifest.recipient_fingerprint {
                        key_envelopes_valid = false;
                        invalid_envelopes.push(name.clone());
                        findings.push(format!("incorrect_key_envelope: recipient mismatch in {name}"));
                    }
                    if env.key_version == manifest.active_key_version {
                        found_active = true;
                        if env.status == "revoked" {
                            key_envelopes_valid = false;
                            invalid_envelopes.push(name.clone());
                            findings.push(format!("incorrect_key_envelope: active {name} revoked"));
                        }
                    }
                }
                Err(e) => {
                    key_envelopes_valid = false;
                    invalid_envelopes.push(name.clone());
                    findings.push(format!("incorrect_key_envelope: malformed {name} ({e})"));
                }
            }
        }
    }
    if !found_active {
        key_envelopes_valid = false;
        findings.push("incorrect_key_envelope: missing active envelope".into());
    }

    let mut chunks_valid = true;
    for (name, data) in &entries {
        if name.starts_with("encrypted_data/") && name.ends_with(".bin") {
            let actual = hex::encode(Sha256::digest(data));
            let expected = tree.entries.get(name);
            if expected.map(|e| e != &actual).unwrap_or(true) || parse_chunk_frame(data).is_err() {
                chunks_valid = false;
                corrupted_chunks.push(name.clone());
                findings.push(format!("corrupted_chunk: {name}"));
            }
        }
    }

    let mut rollback_detected = false;
    let reg_rec = registry
        .as_ref()
        .and_then(|r| r.payload.containers.get(&cid))
        .cloned();
    if let Some(ref rec) = reg_rec {
        if manifest.active_key_version < rec.highest_seen_key_version {
            rollback_detected = true;
            findings.push("rollback_detected: active_key_version regressed".into());
        } else if manifest.active_key_version == rec.highest_seen_key_version
            && manifest.updated_at < rec.highest_seen_updated_at
        {
            rollback_detected = true;
            findings.push("rollback_detected: updated_at regressed".into());
        }
    }

    let hard_ok = signature_valid && manifest_valid && key_envelopes_valid && !rollback_detected;
    let all_ok = hard_ok && (chunks_valid || allow_erasure_repair);
    let classification = if signature_valid && manifest_valid && key_envelopes_valid && chunks_valid && !rollback_detected {
        let norm = std::fs::canonicalize(container_path)
            .unwrap_or_else(|_| container_path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        if let Some(ref rec) = reg_rec {
            if rec.known_genuine_file_hashes.contains(&file_hash) && norm != rec.primary_path {
                AuthenticityClassification::BitForBitCopyOfGenuine
            } else {
                AuthenticityClassification::GenuineOriginal
            }
        } else {
            AuthenticityClassification::GenuineOriginal
        }
    } else if untrusted_signer && !rollback_detected && corrupted_chunks.is_empty() && invalid_envelopes.is_empty() && reg_rec.is_none() {
        AuthenticityClassification::UnauthorizedCopy
    } else {
        AuthenticityClassification::ModifiedCounterfeit
    };

    let mut rep = AuthenticityReport {
        authentic: all_ok,
        classification,
        container_id: Some(cid),
        owner_fingerprint: owner_fp,
        file_sha256: file_hash,
        manifest_sha256: Some(manifest_sha),
        integrity_root_sha256: Some(manifest.integrity_root_sha256),
        active_key_version: Some(manifest.active_key_version),
        signature_valid,
        manifest_valid,
        key_envelopes_valid,
        chunks_valid,
        rollback_detected,
        quarantined: false,
        quarantine_path: None,
        findings,
        corrupted_chunks,
        invalid_envelopes,
    };

    if !rep.authentic {
        if let Some(qdir) = quarantine_dir {
            quarantine_container(container_path, qdir, &mut rep, registry)?;
        } else if let Some(reg) = registry {
            reg.record_event("authenticity_rejected", serde_json::to_value(&rep)?);
            reg.save()?;
        }
    } else if let Some(reg) = registry {
        reg.record_event(
            "authenticity_verified",
            serde_json::json!({
                "container_id": rep.container_id,
                "classification": rep.classification,
                "key_version": rep.active_key_version
            }),
        );
        reg.save()?;
    }

    Ok(rep)
}
