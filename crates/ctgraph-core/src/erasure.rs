//! Authenticated Reed-Solomon GF(2^8) erasure coding engine.

use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CtgraphError, Result};

/// Erasure coding configuration for `.CTgraph` stripes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureConfig {
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl Default for ErasureConfig {
    fn default() -> Self {
        Self {
            data_shards: 4,
            parity_shards: 2,
        }
    }
}

impl ErasureConfig {
    pub fn validate(self) -> Result<()> {
        if self.data_shards == 0 || self.parity_shards == 0 {
            return Err(CtgraphError::MalformedContainer(
                "erasure data_shards and parity_shards must be >= 1".into(),
            ));
        }
        if self.data_shards + self.parity_shards > 256 {
            return Err(CtgraphError::MalformedContainer(
                "GF(2^8) Reed-Solomon supports at most 256 total shards per stripe".into(),
            ));
        }
        Ok(())
    }
}

/// Encode `k` data shard payloads (padded to `shard_len`) into `m` parity shard payloads.
pub fn encode_parity_stripe(
    config: ErasureConfig,
    data_shards: &[Vec<u8>],
) -> Result<(usize, Vec<Vec<u8>>)> {
    config.validate()?;
    if data_shards.len() != config.data_shards {
        return Err(CtgraphError::MalformedContainer(format!(
            "expected {} data shards, got {}",
            config.data_shards,
            data_shards.len()
        )));
    }
    let shard_len = data_shards
        .iter()
        .map(|s| s.len())
        .max()
        .unwrap_or(0)
        .max(1);

    let mut all_shards: Vec<Vec<u8>> = Vec::with_capacity(config.data_shards + config.parity_shards);
    for d in data_shards {
        let mut padded = vec![0u8; shard_len];
        padded[..d.len()].copy_from_slice(d);
        all_shards.push(padded);
    }
    for _ in 0..config.parity_shards {
        all_shards.push(vec![0u8; shard_len]);
    }

    let rs = ReedSolomon::new(config.data_shards, config.parity_shards)
        .map_err(|e| CtgraphError::CryptoError(format!("Reed-Solomon init failed: {e}")))?;
    rs.encode(&mut all_shards)
        .map_err(|e| CtgraphError::CryptoError(format!("Reed-Solomon encode failed: {e}")))?;

    Ok((shard_len, all_shards.split_off(config.data_shards)))
}

/// Reconstruct missing shards in a stripe using Reed-Solomon GF(2^8).
/// Fails deterministically if fewer than `k` valid shards remain.
pub fn reconstruct_stripe(
    config: ErasureConfig,
    shard_len: usize,
    mut shards: Vec<Option<Vec<u8>>>,
    original_lengths: &[usize],
) -> Result<Vec<Vec<u8>>> {
    config.validate()?;
    let total = config.data_shards + config.parity_shards;
    if shards.len() != total {
        return Err(CtgraphError::MalformedContainer(format!(
            "expected {total} shards, got {}",
            shards.len()
        )));
    }

    let available = shards.iter().filter(|s| s.is_some()).count();
    if available < config.data_shards {
        return Err(CtgraphError::InsufficientRedundancy {
            required: config.data_shards,
            available,
        });
    }

    for slot in shards.iter_mut().flatten() {
        if slot.len() < shard_len {
            slot.resize(shard_len, 0);
        }
    }

    let rs = ReedSolomon::new(config.data_shards, config.parity_shards)
        .map_err(|e| CtgraphError::CryptoError(format!("Reed-Solomon init failed: {e}")))?;
    rs.reconstruct(&mut shards)
        .map_err(|e| CtgraphError::CryptoError(format!("Reed-Solomon reconstruct failed: {e}")))?;

    let mut out = Vec::with_capacity(config.data_shards);
    for (idx, maybe_shard) in shards.into_iter().take(config.data_shards).enumerate() {
        let mut s = maybe_shard.ok_or(CtgraphError::InsufficientRedundancy {
            required: config.data_shards,
            available,
        })?;
        let orig_len = *original_lengths.get(idx).unwrap_or(&s.len());
        s.truncate(orig_len);
        out.push(s);
    }
    Ok(out)
}

/// Serialize a `CTGP` parity frame.
pub fn encode_parity_frame(
    stripe_id: u32,
    parity_index: u32,
    config: ErasureConfig,
    shard_len: u32,
    payload: &[u8],
) -> Vec<u8> {
    let digest = Sha256::digest(payload);
    let mut buf = Vec::with_capacity(53 + payload.len());
    buf.extend_from_slice(b"CTGP");
    buf.push(1);
    buf.extend_from_slice(&stripe_id.to_be_bytes());
    buf.extend_from_slice(&parity_index.to_be_bytes());
    buf.extend_from_slice(&(config.data_shards as u16).to_be_bytes());
    buf.extend_from_slice(&(config.parity_shards as u16).to_be_bytes());
    buf.extend_from_slice(&shard_len.to_be_bytes());
    buf.extend_from_slice(&digest);
    buf.extend_from_slice(payload);
    buf
}

/// Parsed parity frame metadata and payload.
#[derive(Debug, Clone)]
pub struct ParityFrame {
    pub stripe_id: u32,
    pub parity_index: u32,
    pub config: ErasureConfig,
    pub shard_len: u32,
    pub payload: Vec<u8>,
}

/// Parse and verify the SHA-256 integrity of a `CTGP` parity frame.
pub fn decode_parity_frame(raw: &[u8]) -> Result<ParityFrame> {
    if raw.len() < 53 || &raw[..4] != b"CTGP" || raw[4] != 1 {
        return Err(CtgraphError::MalformedContainer("invalid CTGP parity frame".into()));
    }
    let stripe_id = u32::from_be_bytes(raw[5..9].try_into().unwrap());
    let parity_index = u32::from_be_bytes(raw[9..13].try_into().unwrap());
    let k = u16::from_be_bytes(raw[13..15].try_into().unwrap()) as usize;
    let m = u16::from_be_bytes(raw[15..17].try_into().unwrap()) as usize;
    let shard_len = u32::from_be_bytes(raw[17..21].try_into().unwrap());
    let expected_hash = &raw[21..53];
    let payload = &raw[53..];
    let actual_hash = Sha256::digest(payload);
    if actual_hash.as_slice() != expected_hash {
        return Err(CtgraphError::IntegrityFailed(format!(
            "parity stripe {stripe_id} shard {parity_index} checksum mismatch"
        )));
    }
    let config = ErasureConfig {
        data_shards: k,
        parity_shards: m,
    };
    config.validate()?;
    Ok(ParityFrame {
        stripe_id,
        parity_index,
        config,
        shard_len,
        payload: payload.to_vec(),
    })
}
