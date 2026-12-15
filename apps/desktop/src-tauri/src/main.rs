//! TIME-SWAP Desktop Application backend sharing `ctgraph-core`.

use std::path::PathBuf;

use ctgraph_core::{
    create_container, inspect_container, protect_private_key_bundle, recover_container,
    rotate_container_key, unlock_private_key_bundle, CipherAlgorithm, CreateContainerOptions,
    IdentityKeyPair, InputFileSpec, PublicKeyBundle, RotationReason,
};

#[tauri::command]
fn desktop_keygen(key_id: String, passphrase: String, out_dir: String) -> Result<String, String> {
    let kp = IdentityKeyPair::generate(key_id, false).map_err(|e| e.to_string())?;
    let dir = PathBuf::from(out_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let pub_path = dir.join(format!("{}.pub.json", kp.public.key_id));
    let priv_path = dir.join(format!("{}.priv.enc.json", kp.public.key_id));
    std::fs::write(&pub_path, serde_json::to_vec_pretty(&kp.public).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let enc = protect_private_key_bundle(&kp.private, &passphrase).map_err(|e| e.to_string())?;
    std::fs::write(&priv_path, enc).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "fingerprint": kp.public.fingerprint,
        "pub_path": pub_path,
        "priv_path": priv_path
    })
    .to_string())
}

#[tauri::command]
fn desktop_inspect(container_path: String, trusted_pub_path: Option<String>) -> Result<String, String> {
    let trusted: Option<PublicKeyBundle> = match trusted_pub_path {
        Some(p) => Some(
            serde_json::from_slice(&std::fs::read(p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let report = inspect_container(&PathBuf::from(container_path), trusted.as_ref())
        .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
}

#[tauri::command]
fn desktop_encrypt(
    output_path: String,
    file_paths: Vec<String>,
    recipient_pub_path: String,
    cipher: String,
) -> Result<String, String> {
    let recip: PublicKeyBundle = serde_json::from_slice(
        &std::fs::read(recipient_pub_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let alg = match cipher.as_str() {
        "chacha20-poly1305" => CipherAlgorithm::ChaCha20Poly1305,
        "xchacha20-poly1305" => CipherAlgorithm::XChaCha20Poly1305,
        _ => CipherAlgorithm::Aes256Gcm,
    };
    let specs: Vec<InputFileSpec> = file_paths
        .into_iter()
        .map(|p| {
            let pb = PathBuf::from(&p);
            InputFileSpec {
                relative_path: pb
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                disk_path: pb,
            }
        })
        .collect();
    let mut opts = CreateContainerOptions::default();
    opts.cipher = alg;
    let manifest = create_container(&PathBuf::from(output_path), &specs, &recip, None, &opts)
        .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())
}

#[tauri::command]
fn desktop_recover(
    container_path: String,
    out_dir: String,
    priv_key_path: String,
    passphrase: String,
) -> Result<String, String> {
    let priv_bundle = unlock_private_key_bundle(
        &std::fs::read(priv_key_path).map_err(|e| e.to_string())?,
        &passphrase,
    )
    .map_err(|e| e.to_string())?;
    let report = recover_container(
        &PathBuf::from(container_path),
        &PathBuf::from(out_dir),
        Some(&priv_bundle),
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
}

#[tauri::command]
fn desktop_rotate(
    container_path: String,
    journal_path: String,
    recipient_pub_path: String,
) -> Result<String, String> {
    let recip: PublicKeyBundle = serde_json::from_slice(
        &std::fs::read(recipient_pub_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let manifest = rotate_container_key(
        &PathBuf::from(container_path),
        &PathBuf::from(journal_path),
        &recip,
        None,
        RotationReason::AdministratorRequested,
        false,
    )
    .map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            desktop_keygen,
            desktop_inspect,
            desktop_encrypt,
            desktop_recover,
            desktop_rotate
        ])
        .run(tauri::generate_context!())
        .expect("error running TIME-SWAP desktop application");
}
