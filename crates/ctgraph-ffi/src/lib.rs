//! C ABI bindings for Python, Node.js, C/C++, Swift, and Kotlin clients.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

use ctgraph_core::{
    create_container, inspect_container, recover_container, rotate_container_key,
    verify_container_authenticity, CipherAlgorithm, ContainerIdentityRegistry,
    CreateContainerOptions, IdentityKeyPair, InputFileSpec, KemMode, PrivateKeyBundle,
    PublicKeyBundle, RotationReason,
};

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut())
}

unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_string())
}

/// Free a string allocated by `ctgraph_*` FFI functions.
#[no_mangle]
pub unsafe extern "C" fn ctgraph_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Generate a new hybrid identity keypair JSON `{ "public": ..., "private": ... }`.
#[no_mangle]
pub extern "C" fn ctgraph_generate_keypair_json(
    key_id: *const c_char,
    include_rsa4096: bool,
) -> *mut c_char {
    let id = unsafe { read_c_str(key_id) }.unwrap_or_else(|| "default".into());
    match IdentityKeyPair::generate(id, include_rsa4096) {
        Ok(kp) => to_c_string(
            serde_json::json!({
                "ok": true,
                "public": kp.public,
                "private": kp.private,
            })
            .to_string(),
        ),
        Err(e) => to_c_string(serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()),
    }
}

/// Inspect a `.CTgraph` container using only public keys (JSON result).
#[no_mangle]
pub extern "C" fn ctgraph_inspect_json(
    container_path: *const c_char,
    trusted_public_json: *const c_char,
) -> *mut c_char {
    let Some(cpath) = (unsafe { read_c_str(container_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null container_path"}"#.into());
    };
    let trusted: Option<PublicKeyBundle> = unsafe { read_c_str(trusted_public_json) }
        .and_then(|s| serde_json::from_str(&s).ok());
    match inspect_container(Path::new(&cpath), trusted.as_ref()) {
        Ok(report) => to_c_string(
            serde_json::json!({ "ok": true, "report": report }).to_string(),
        ),
        Err(e) => to_c_string(
            serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
        ),
    }
}

/// Create a `.CTgraph` container from JSON file specs `[ { "relative_path": ..., "disk_path": ... } ]`.
#[no_mangle]
pub extern "C" fn ctgraph_create_json(
    output_path: *const c_char,
    files_json: *const c_char,
    recipient_public_json: *const c_char,
    signer_private_json: *const c_char,
    cipher_id: u8,
) -> *mut c_char {
    let Some(out) = (unsafe { read_c_str(output_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null output_path"}"#.into());
    };
    let Some(fjson) = (unsafe { read_c_str(files_json) }) else {
        return to_c_string(r#"{"ok":false,"error":"null files_json"}"#.into());
    };
    let Some(pjson) = (unsafe { read_c_str(recipient_public_json) }) else {
        return to_c_string(r#"{"ok":false,"error":"null recipient_public_json"}"#.into());
    };

    let parsed_files: Vec<serde_json::Value> = match serde_json::from_str(&fjson) {
        Ok(v) => v,
        Err(e) => return to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    };
    let specs: Vec<InputFileSpec> = parsed_files
        .into_iter()
        .filter_map(|v| {
            Some(InputFileSpec {
                relative_path: v["relative_path"].as_str()?.to_string(),
                disk_path: v["disk_path"].as_str()?.into(),
            })
        })
        .collect();
    let recip: PublicKeyBundle = match serde_json::from_str(&pjson) {
        Ok(v) => v,
        Err(e) => return to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    };
    let signer: Option<PrivateKeyBundle> = unsafe { read_c_str(signer_private_json) }
        .and_then(|s| serde_json::from_str(&s).ok());
    let cipher = CipherAlgorithm::from_id(cipher_id).unwrap_or(CipherAlgorithm::Aes256Gcm);

    let mut opts = CreateContainerOptions::default();
    opts.cipher = cipher;
    opts.kem_mode = KemMode::HybridX25519MlKem768;

    match create_container(Path::new(&out), &specs, &recip, signer.as_ref(), &opts) {
        Ok(manifest) => to_c_string(serde_json::json!({"ok":true,"manifest":manifest}).to_string()),
        Err(e) => to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    }
}

/// Recover a `.CTgraph` container with authorized private key JSON.
#[no_mangle]
pub extern "C" fn ctgraph_recover_json(
    container_path: *const c_char,
    output_dir: *const c_char,
    private_key_json: *const c_char,
    trusted_signer_json: *const c_char,
) -> *mut c_char {
    let Some(cpath) = (unsafe { read_c_str(container_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null container_path"}"#.into());
    };
    let Some(odir) = (unsafe { read_c_str(output_dir) }) else {
        return to_c_string(r#"{"ok":false,"error":"null output_dir"}"#.into());
    };
    let priv_key: Option<PrivateKeyBundle> = unsafe { read_c_str(private_key_json) }
        .and_then(|s| serde_json::from_str(&s).ok());
    let signer_pub: Option<PublicKeyBundle> = unsafe { read_c_str(trusted_signer_json) }
        .and_then(|s| serde_json::from_str(&s).ok());

    match recover_container(
        Path::new(&cpath),
        Path::new(&odir),
        priv_key.as_ref(),
        signer_pub.as_ref(),
        None,
    ) {
        Ok(report) => to_c_string(serde_json::json!({"ok":true,"report":report}).to_string()),
        Err(e) => to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    }
}

/// Rotate container key version atomically.
#[no_mangle]
pub extern "C" fn ctgraph_rotate_json(
    container_path: *const c_char,
    journal_path: *const c_char,
    recipient_public_json: *const c_char,
    signer_private_json: *const c_char,
) -> *mut c_char {
    let Some(cpath) = (unsafe { read_c_str(container_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null container_path"}"#.into());
    };
    let Some(jpath) = (unsafe { read_c_str(journal_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null journal_path"}"#.into());
    };
    let Some(pjson) = (unsafe { read_c_str(recipient_public_json) }) else {
        return to_c_string(r#"{"ok":false,"error":"null recipient_public_json"}"#.into());
    };
    let recip: PublicKeyBundle = match serde_json::from_str(&pjson) {
        Ok(v) => v,
        Err(e) => return to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    };
    let signer: Option<PrivateKeyBundle> = unsafe { read_c_str(signer_private_json) }
        .and_then(|s| serde_json::from_str(&s).ok());

    match rotate_container_key(
        Path::new(&cpath),
        Path::new(&jpath),
        &recip,
        signer.as_ref(),
        RotationReason::AdministratorRequested,
        false,
    ) {
        Ok(manifest) => to_c_string(serde_json::json!({"ok":true,"manifest":manifest}).to_string()),
        Err(e) => to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    }
}

/// Run offline anti-clone authenticity verification against the protected registry.
#[no_mangle]
pub extern "C" fn ctgraph_verify_authenticity_json(
    container_path: *const c_char,
    registry_path: *const c_char,
    trusted_public_json: *const c_char,
    quarantine_dir: *const c_char,
) -> *mut c_char {
    let Some(cpath) = (unsafe { read_c_str(container_path) }) else {
        return to_c_string(r#"{"ok":false,"error":"null container_path"}"#.into());
    };
    let mut reg = unsafe { read_c_str(registry_path) }
        .and_then(|rp| ContainerIdentityRegistry::open_or_create(Path::new(&rp), None).ok());
    let trusted: Vec<PublicKeyBundle> = unsafe { read_c_str(trusted_public_json) }
        .and_then(|s| serde_json::from_str::<PublicKeyBundle>(&s).ok())
        .into_iter()
        .collect();
    let qdir = unsafe { read_c_str(quarantine_dir) };

    match verify_container_authenticity(
        Path::new(&cpath),
        reg.as_mut(),
        &trusted,
        qdir.as_deref().map(Path::new),
        false,
    ) {
        Ok(report) => to_c_string(serde_json::json!({"ok":true,"report":report}).to_string()),
        Err(e) => to_c_string(serde_json::json!({"ok":false,"error":e.to_string()}).to_string()),
    }
}
