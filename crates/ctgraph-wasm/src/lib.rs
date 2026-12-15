//! Browser-safe WebAssembly interface for TIME-SWAP `.CTgraph`.
//! Private keys never leave the client; only inspection, verification, and encryption are exposed.

use std::io::Cursor;
use wasm_bindgen::prelude::*;

use ctgraph_core::{
    read_validated_archive, verify_manifest_signature, IntegrityTree, Manifest, PublicKeyBundle,
};

#[wasm_bindgen]
pub fn inspect_ctgraph_bytes(container_bytes: &[u8], trusted_public_json: Option<String>) -> String {
    let cursor = Cursor::new(container_bytes);
    let entries = match read_validated_archive(cursor) {
        Ok(e) => e,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    let manifest: Manifest = match entries.get("manifest.json").and_then(|b| serde_json::from_slice(b).ok()) {
        Some(m) => m,
        None => return serde_json::json!({ "ok": false, "error": "missing manifest.json" }).to_string(),
    };
    let tree: IntegrityTree = match entries.get("integrity/integrity_tree.bin").and_then(|b| serde_json::from_slice(b).ok()) {
        Some(t) => t,
        None => return serde_json::json!({ "ok": false, "error": "missing integrity_tree.bin" }).to_string(),
    };
    let sig_verified = if let (Some(pub_json), Some(sig_raw)) =
        (trusted_public_json, entries.get("signatures/manifest.sig"))
    {
        match (
            serde_json::from_str::<PublicKeyBundle>(&pub_json),
            serde_json::from_slice::<serde_json::Value>(sig_raw),
        ) {
            (Ok(pub_bundle), Ok(sig_val)) => {
                if let Some(hex_sig) = sig_val["signature_hex"].as_str() {
                    let bytes: Vec<u8> = (0..hex_sig.len())
                        .step_by(2)
                        .filter_map(|i| u8::from_str_radix(&hex_sig[i..i + 2], 16).ok())
                        .collect();
                    verify_manifest_signature(
                        &pub_bundle,
                        &entries["manifest.json"],
                        &manifest.integrity_root_sha256,
                        &bytes,
                    )
                    .is_ok()
                } else {
                    false
                }
            }
            _ => false,
        }
    } else {
        false
    };

    serde_json::json!({
        "ok": true,
        "manifest": manifest,
        "entry_count": entries.len(),
        "merkle_root": tree.merkle_root_sha256,
        "signature_verified": sig_verified,
        "access_mode": "public-key-only-browser",
    })
    .to_string()
}
