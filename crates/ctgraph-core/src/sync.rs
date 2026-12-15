//! Offline-first synchronization journal, checkpoints, retry queue, and backoff scheduler.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkTransferState {
    Pending,
    Uploaded,
    Verified,
    FailedRetryable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkCheckpoint {
    pub chunk_path: String,
    pub sha256_hex: String,
    pub state: ChunkTransferState,
    pub attempts: u32,
    pub next_retry_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncJournal {
    pub container_id: String,
    pub operation_id: String,
    pub direction: String, // "upload" | "download"
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub online: bool,
    pub checkpoints: BTreeMap<String, ChunkCheckpoint>,
}

impl SyncJournal {
    pub fn new(
        container_id: impl Into<String>,
        operation_id: impl Into<String>,
        direction: impl Into<String>,
        chunk_hashes: BTreeMap<String, String>,
    ) -> Self {
        let now = Utc::now();
        let checkpoints = chunk_hashes
            .into_iter()
            .map(|(chunk_path, sha256_hex)| {
                (
                    chunk_path.clone(),
                    ChunkCheckpoint {
                        chunk_path,
                        sha256_hex,
                        state: ChunkTransferState::Pending,
                        attempts: 0,
                        next_retry_at: None,
                    },
                )
            })
            .collect();
        Self {
            container_id: container_id.into(),
            operation_id: operation_id.into(),
            direction: direction.into(),
            created_at: now,
            updated_at: now,
            online: false,
            checkpoints,
        }
    }

    /// Record a verified chunk transfer idempotently.
    pub fn mark_verified(&mut self, chunk_path: &str) {
        if let Some(cp) = self.checkpoints.get_mut(chunk_path) {
            cp.state = ChunkTransferState::Verified;
            cp.next_retry_at = None;
            self.updated_at = Utc::now();
        }
    }

    /// Record a connection loss or retryable error with bounded exponential backoff.
    pub fn mark_connection_lost(&mut self, chunk_path: &str) {
        self.online = false;
        let now = Utc::now();
        if let Some(cp) = self.checkpoints.get_mut(chunk_path) {
            cp.attempts = cp.attempts.saturating_add(1);
            let delay_secs = 2i64.saturating_pow(cp.attempts.min(8));
            cp.state = ChunkTransferState::FailedRetryable;
            cp.next_retry_at = Some(now + Duration::seconds(delay_secs));
            self.updated_at = now;
        }
    }

    /// Return chunks eligible for resumable transfer (skipping already verified chunks).
    pub fn pending_chunks(&self, now: DateTime<Utc>) -> Vec<&ChunkCheckpoint> {
        self.checkpoints
            .values()
            .filter(|cp| match cp.state {
                ChunkTransferState::Verified => false,
                ChunkTransferState::Pending | ChunkTransferState::Uploaded => true,
                ChunkTransferState::FailedRetryable => {
                    cp.next_retry_at.map(|t| now >= t).unwrap_or(true)
                }
            })
            .collect()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("journal.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)?;
        Ok(serde_json::from_slice(&raw)?)
    }
}
