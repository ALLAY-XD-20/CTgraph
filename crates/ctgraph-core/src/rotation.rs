//! TIME-SWAP Hybrid Key Rotation Engine.
//!
//! Supports scheduled (default 15-minute interval) and event-driven rotation with
//! atomic write-ahead journal commits, rollback safety, historical envelope retention,
//! and explicit key revocation.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

use crate::container::{
    read_validated_archive, IntegrityTree, Manifest, RecoveryManifest, RotationAuditRecord,
    CTGRAPH_MIMETYPE,
};
use crate::crypto::{
    sign_manifest, wrap_dek_for_recipient, KeyEnvelope, PrivateKeyBundle, PublicKeyBundle,
    SecretKey32,
};
use crate::error::{CtgraphError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationReason {
    ScheduledInterval,
    AdministratorRequested,
    SuspectedCompromise,
    SecurityPolicyModification,
    RecoveryRekeying,
}

impl RotationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScheduledInterval => "scheduled_interval",
            Self::AdministratorRequested => "administrator_requested",
            Self::SuspectedCompromise => "suspected_compromise",
            Self::SecurityPolicyModification => "security_policy_modification",
            Self::RecoveryRekeying => "recovery_rekeying",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationJournalEntry {
    pub tx_id: String,
    pub started_at: DateTime<Utc>,
    pub from_version: u32,
    pub to_version: u32,
    pub reason: String,
    pub state: String, // "prepared" | "committed" | "rolled_back"
}

/// Check whether a time-based rotation is due according to the container's `RotationPolicy`.
pub fn is_time_rotation_due(manifest: &Manifest, now: DateTime<Utc>) -> bool {
    if !manifest.rotation_policy.time_based_enabled {
        return false;
    }
    let elapsed = (now - manifest.updated_at).num_seconds();
    elapsed >= manifest.rotation_policy.interval_seconds as i64
}

/// Atomically rotate a `.CTgraph` container to a new key version (`V + 1`) while retaining
/// all historical key envelopes (`envelope_0001.bin .. envelope_V.bin`) so older chunks
/// remain decryptable until explicit retention removal.
pub fn rotate_container_key(
    container_path: &Path,
    journal_path: &Path,
    recipient_public: &PublicKeyBundle,
    sender_signing_key: Option<&PrivateKeyBundle>,
    reason: RotationReason,
    simulate_crash_before_commit: bool,
) -> Result<Manifest> {
    let file = File::open(container_path)?;
    let mut entries = read_validated_archive(file)?;

    let mut manifest: Manifest = serde_json::from_slice(
        entries
            .get("manifest.json")
            .ok_or_else(|| CtgraphError::MalformedContainer("missing manifest.json".into()))?,
    )?;
    if !manifest.rotation_policy.event_based_enabled
        && reason != RotationReason::ScheduledInterval
    {
        return Err(CtgraphError::RotationError(
            "event-based rotation is disabled by container policy".into(),
        ));
    }

    let from_version = manifest.active_key_version;
    let to_version = from_version + 1;
    let tx_id = Uuid::new_v4().to_string();

    // Step 1: Persist WAL journal entry in `prepared` state
    let mut journal = RotationJournalEntry {
        tx_id: tx_id.clone(),
        started_at: Utc::now(),
        from_version,
        to_version,
        reason: reason.as_str().into(),
        state: "prepared".into(),
    };
    write_journal(journal_path, &journal)?;

    // Step 2: Generate new DEK_{V+1} and encapsulate new key envelope (retaining historical envelopes!)
    let new_dek = SecretKey32::random();
    let new_env = wrap_dek_for_recipient(
        &new_dek,
        recipient_public,
        manifest.container_id.as_bytes(),
        to_version,
        Some(from_version),
        reason.as_str(),
        manifest.kem_mode,
        None,
    )?;
    let env_name = format!("key_envelopes/envelope_{to_version:04}.bin");
    let env_bytes = serde_json::to_vec_pretty(&new_env)?;
    entries.insert(env_name.clone(), env_bytes);

    // Step 3: Append rotation audit record to recovery_manifest.bin
    let mut rec_manifest: RecoveryManifest = serde_json::from_slice(
        entries
            .get("recovery/recovery_manifest.bin")
            .ok_or_else(|| CtgraphError::MalformedContainer("missing recovery_manifest.bin".into()))?,
    )?;
    rec_manifest.rotation_audit.push(RotationAuditRecord {
        event_id: tx_id.clone(),
        timestamp: Utc::now(),
        from_version: Some(from_version),
        to_version,
        reason: reason.as_str().into(),
        status: "committed".into(),
    });
    let rec_bytes = serde_json::to_vec_pretty(&rec_manifest)?;
    entries.insert("recovery/recovery_manifest.bin".into(), rec_bytes);

    // Step 4: Rebuild integrity tree preserving all chunks, parity, and historical envelopes
    let mut tree_entries: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &entries {
        if k == "mimetype"
            || k == "manifest.json"
            || k == "signatures/manifest.sig"
            || k == "integrity/integrity_tree.bin"
        {
            continue;
        }
        tree_entries.insert(k.clone(), hex::encode(Sha256::digest(v)));
    }
    let tree = IntegrityTree::from_entries(tree_entries);
    let tree_bytes = serde_json::to_vec_pretty(&tree)?;
    entries.insert("integrity/integrity_tree.bin".into(), tree_bytes);

    manifest.active_key_version = to_version;
    manifest.updated_at = Utc::now();
    manifest.integrity_root_sha256 = tree.merkle_root_sha256.clone();
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    entries.insert("manifest.json".into(), manifest_bytes.clone());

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
    entries.insert("signatures/manifest.sig".into(), serde_json::to_vec_pretty(&sig_doc)?);

    // Step 5: Write staging archive; simulate crash if requested for testing rollback
    let tmp_path = staging_path(container_path);
    write_archive_from_map(&tmp_path, &entries)?;
    if simulate_crash_before_commit {
        return Err(CtgraphError::RotationError(
            "simulated crash before atomic commit; staging left uncommitted".into(),
        ));
    }

    // Step 6: Atomic rename + mark journal committed
    std::fs::rename(&tmp_path, container_path)?;
    journal.state = "committed".into();
    write_journal(journal_path, &journal)?;
    Ok(manifest)
}

/// Recover/rollback an incomplete rotation transaction by cleaning any uncommitted staging file
/// and marking the WAL entry `rolled_back`.
pub fn rollback_incomplete_rotation(
    container_path: &Path,
    journal_path: &Path,
) -> Result<Option<RotationJournalEntry>> {
    let tmp_path = staging_path(container_path);
    if tmp_path.exists() {
        std::fs::remove_file(&tmp_path)?;
    }
    if !journal_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(journal_path)?;
    let mut entry: RotationJournalEntry = serde_json::from_slice(&raw)?;
    if entry.state == "prepared" {
        entry.state = "rolled_back".into();
        write_journal(journal_path, &entry)?;
    }
    Ok(Some(entry))
}

/// Mark a historical key version envelope as `revoked` inside the container.
pub fn revoke_key_version(
    container_path: &Path,
    key_version: u32,
    sender_signing_key: Option<&PrivateKeyBundle>,
) -> Result<()> {
    let file = File::open(container_path)?;
    let mut entries = read_validated_archive(file)?;
    let env_name = format!("key_envelopes/envelope_{key_version:04}.bin");
    let raw_env = entries
        .get(&env_name)
        .ok_or(CtgraphError::KeyUnavailable(key_version))?;
    let mut env: KeyEnvelope = serde_json::from_slice(raw_env)?;
    env.status = "revoked".into();
    entries.insert(env_name, serde_json::to_vec_pretty(&env)?);

    let mut manifest: Manifest = serde_json::from_slice(&entries["manifest.json"])?;
    let mut tree_entries: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &entries {
        if k == "mimetype"
            || k == "manifest.json"
            || k == "signatures/manifest.sig"
            || k == "integrity/integrity_tree.bin"
        {
            continue;
        }
        tree_entries.insert(k.clone(), hex::encode(Sha256::digest(v)));
    }
    let tree = IntegrityTree::from_entries(tree_entries);
    entries.insert("integrity/integrity_tree.bin".into(), serde_json::to_vec_pretty(&tree)?);
    manifest.updated_at = Utc::now();
    manifest.integrity_root_sha256 = tree.merkle_root_sha256.clone();
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    entries.insert("manifest.json".into(), manifest_bytes.clone());

    if let Some(signer) = sender_signing_key {
        let sig = sign_manifest(signer, &manifest_bytes, &manifest.integrity_root_sha256)?;
        let sig_doc = serde_json::json!({
            "algorithm": "ed25519",
            "signer_fingerprint": signer.fingerprint,
            "signature_hex": hex::encode(sig),
        });
        entries.insert("signatures/manifest.sig".into(), serde_json::to_vec_pretty(&sig_doc)?);
    }

    let tmp_path = staging_path(container_path);
    write_archive_from_map(&tmp_path, &entries)?;
    std::fs::rename(&tmp_path, container_path)?;
    Ok(())
}

fn staging_path(container_path: &Path) -> PathBuf {
    container_path.with_extension("CTgraph.rotate.tmp")
}

fn write_journal(path: &Path, entry: &RotationJournalEntry) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(entry)?;
    let mut f = File::create(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}

fn write_archive_from_map(path: &Path, entries: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    let f = File::create(path)?;
    let mut zip = ZipWriter::new(f);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    zip.start_file("mimetype", stored)?;
    zip.write_all(CTGRAPH_MIMETYPE.as_bytes())?;

    for (name, data) in entries {
        if name == "mimetype" {
            continue;
        }
        let opts = if name.starts_with("encrypted_data/")
            || name.starts_with("parity/")
            || name == "metadata.bin"
        {
            stored
        } else {
            deflated
        };
        zip.start_file(name, opts)?;
        zip.write_all(data)?;
    }
    let inner = zip.finish()?;
    inner.sync_all()?;
    Ok(())
}
