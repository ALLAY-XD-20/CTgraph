//! Standardized cryptographic primitives for TIME-SWAP `.CTgraph`.
//!
//! Supported primitives:
//! - Symmetric AEAD: AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305
//! - Key Establishment: Hybrid X25519 + ML-KEM-768 (FIPS 203), RSA-4096 OAEP-SHA256 (legacy)
//! - Signatures: Ed25519
//! - KDFs: HKDF-SHA256, Argon2id

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    EncodedSizeUser, KemCore, MlKem768,
};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CtgraphError, Result};

/// Symmetric AEAD cipher identifiers stored in `.CTgraph` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherAlgorithm {
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2,
    XChaCha20Poly1305 = 3,
}

impl CipherAlgorithm {
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            3 => Ok(Self::XChaCha20Poly1305),
            other => Err(CtgraphError::MalformedContainer(format!(
                "unsupported cipher id {other}"
            ))),
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }
}

/// Key establishment mode for `.CTgraph` envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KemMode {
    HybridX25519MlKem768,
    Rsa4096Legacy,
}

/// 32-byte symmetric key material zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32(pub [u8; 32]);

impl SecretKey32 {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != 32 {
            return Err(CtgraphError::CryptoError("expected 32-byte key".into()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Public key bundle safe for distribution and inclusion inside `public_key.bin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyBundle {
    pub format_version: u32,
    pub key_id: String,
    pub fingerprint: String,
    pub created_at: DateTime<Utc>,
    pub ed25519_pub_b64: String,
    pub x25519_pub_b64: String,
    pub mlkem768_pub_b64: String,
    pub rsa4096_spki_pem: Option<String>,
}

/// Private identity keys. MUST NEVER be stored inside `.CTgraph` containers.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKeyBundle {
    pub format_version: u32,
    pub key_id: String,
    pub fingerprint: String,
    pub ed25519_seed_b64: String,
    pub x25519_secret_b64: String,
    pub mlkem768_dk_b64: String,
    pub rsa4096_pkcs8_pem: Option<String>,
}

/// Paired identity keys generated for a TIME-SWAP principal.
pub struct IdentityKeyPair {
    pub public: PublicKeyBundle,
    pub private: PrivateKeyBundle,
}

impl IdentityKeyPair {
    /// Generate a fresh hybrid post-quantum + classical identity keypair.
    pub fn generate(key_id: impl Into<String>, include_rsa4096_legacy: bool) -> Result<Self> {
        let key_id = key_id.into();

        let mut ed_seed = [0u8; 32];
        OsRng.fill_bytes(&mut ed_seed);
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_vk = ed_sk.verifying_key();

        let x_sk = X25519Secret::random_from_rng(OsRng);
        let x_pk = X25519Public::from(&x_sk);

        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let ek_bytes = ek.as_bytes();
        let dk_bytes = dk.as_bytes();

        let (rsa_pub_pem, rsa_priv_pem) = if include_rsa4096_legacy {
            let rsa_sk = RsaPrivateKey::new(&mut OsRng, 4096)
                .map_err(|e| CtgraphError::CryptoError(format!("RSA-4096 keygen failed: {e}")))?;
            let rsa_pk = RsaPublicKey::from(&rsa_sk);
            let priv_pem = rsa_sk
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
                .to_string();
            let pub_pem = rsa_pk
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            (Some(pub_pem), Some(priv_pem))
        } else {
            (None, None)
        };

        let mut fp_hasher = Sha256::new();
        fp_hasher.update(b"CTGRAPH-PUBKEY-FP-V1\x00");
        fp_hasher.update(ed_vk.as_bytes());
        fp_hasher.update(x_pk.as_bytes());
        fp_hasher.update(ek_bytes.as_slice());
        let fingerprint = hex::encode(fp_hasher.finalize());

        let public = PublicKeyBundle {
            format_version: 1,
            key_id: key_id.clone(),
            fingerprint: fingerprint.clone(),
            created_at: Utc::now(),
            ed25519_pub_b64: B64.encode(ed_vk.as_bytes()),
            x25519_pub_b64: B64.encode(x_pk.as_bytes()),
            mlkem768_pub_b64: B64.encode(ek_bytes.as_slice()),
            rsa4096_spki_pem: rsa_pub_pem,
        };
        let private = PrivateKeyBundle {
            format_version: 1,
            key_id,
            fingerprint,
            ed25519_seed_b64: B64.encode(ed_seed),
            x25519_secret_b64: B64.encode(x_sk.to_bytes()),
            mlkem768_dk_b64: B64.encode(dk_bytes.as_slice()),
            rsa4096_pkcs8_pem: rsa_priv_pem,
        };
        ed_seed.zeroize();
        Ok(Self { public, private })
    }
}

/// Encrypt private key bundle at rest with Argon2id + AES-256-GCM.
pub fn protect_private_key_bundle(private: &PrivateKeyBundle, passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut kek = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut kek)
        .map_err(|e| CtgraphError::CryptoError(format!("Argon2id KDF failed: {e}")))?;

    let serialized = serde_json::to_vec(private)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct_and_tag = aead_encrypt(
        CipherAlgorithm::Aes256Gcm,
        &SecretKey32(kek),
        &nonce,
        &serialized,
        b"CTGRAPH-PRIVKEY-STORE-V1",
    )?;
    kek.zeroize();

    let envelope = serde_json::json!({
        "format": "ctgraph-encrypted-private-key-v1",
        "kdf": "argon2id",
        "cipher": "aes-256-gcm",
        "salt_b64": B64.encode(salt),
        "nonce_b64": B64.encode(nonce),
        "ciphertext_b64": B64.encode(ct_and_tag),
    });
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

/// Decrypt an Argon2id-protected private key bundle.
pub fn unlock_private_key_bundle(protected_json: &[u8], passphrase: &str) -> Result<PrivateKeyBundle> {
    let v: serde_json::Value = serde_json::from_slice(protected_json)?;
    let salt = B64
        .decode(v["salt_b64"].as_str().unwrap_or_default())
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    let nonce = B64
        .decode(v["nonce_b64"].as_str().unwrap_or_default())
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    let ct = B64
        .decode(v["ciphertext_b64"].as_str().unwrap_or_default())
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;

    let mut kek = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut kek)
        .map_err(|e| CtgraphError::CryptoError(format!("Argon2id KDF failed: {e}")))?;
    let pt = aead_decrypt(
        CipherAlgorithm::Aes256Gcm,
        &SecretKey32(kek),
        &nonce,
        &ct,
        b"CTGRAPH-PRIVKEY-STORE-V1",
    )?;
    kek.zeroize();
    Ok(serde_json::from_slice(&pt)?)
}

/// Encrypt plaintext with the selected AEAD algorithm. Returns `ciphertext || tag(16)`.
pub fn aead_encrypt(
    algo: CipherAlgorithm,
    key: &SecretKey32,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != algo.nonce_len() {
        return Err(CtgraphError::CryptoError(format!(
            "invalid nonce length {} for {}",
            nonce.len(),
            algo.as_str()
        )));
    }
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match algo {
        CipherAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .encrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))
        }
        CipherAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))
        }
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .encrypt(XNonce::from_slice(nonce), payload)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))
        }
    }
}

/// Decrypt `ciphertext || tag(16)` with the selected AEAD algorithm.
pub fn aead_decrypt(
    algo: CipherAlgorithm,
    key: &SecretKey32,
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != algo.nonce_len() {
        return Err(CtgraphError::AuthenticationFailed(format!(
            "invalid nonce length {}",
            nonce.len()
        )));
    }
    if ciphertext_and_tag.len() < 16 {
        return Err(CtgraphError::AuthenticationFailed(
            "truncated AEAD ciphertext".into(),
        ));
    }
    let payload = Payload {
        msg: ciphertext_and_tag,
        aad,
    };
    match algo {
        CipherAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .decrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| CtgraphError::AuthenticationFailed("AES-256-GCM tag mismatch".into()))
        }
        CipherAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| {
                    CtgraphError::AuthenticationFailed("ChaCha20-Poly1305 tag mismatch".into())
                })
        }
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            cipher
                .decrypt(XNonce::from_slice(nonce), payload)
                .map_err(|_| {
                    CtgraphError::AuthenticationFailed("XChaCha20-Poly1305 tag mismatch".into())
                })
        }
    }
}

/// Derive a per-chunk 256-bit key from a container DEK using HKDF-SHA256.
pub fn derive_chunk_key(
    dek: &SecretKey32,
    key_version: u32,
    file_id: u32,
    chunk_index: u32,
    algo: CipherAlgorithm,
) -> Result<SecretKey32> {
    let mut salt = [0u8; 8];
    salt[..4].copy_from_slice(&file_id.to_be_bytes());
    salt[4..8].copy_from_slice(&chunk_index.to_be_bytes());

    let mut info = Vec::with_capacity(32);
    info.extend_from_slice(b"CTGRAPH-CHUNK-KEY-V1\x00");
    info.extend_from_slice(&key_version.to_be_bytes());
    info.push(algo as u8);

    let hk = Hkdf::<Sha256>::new(Some(&salt), dek.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    Ok(SecretKey32(okm))
}

/// Derive the metadata key from a container DEK using HKDF-SHA256.
pub fn derive_metadata_key(
    dek: &SecretKey32,
    container_id: &[u8; 16],
    key_version: u32,
) -> Result<SecretKey32> {
    let mut info = Vec::with_capacity(32);
    info.extend_from_slice(b"CTGRAPH-META-KEY-V1\x00");
    info.extend_from_slice(&key_version.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(container_id), dek.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    Ok(SecretKey32(okm))
}

/// Versioned key envelope stored inside `key_envelopes/envelope_XXXX.bin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEnvelope {
    pub key_version: u32,
    pub status: String,
    pub kem_mode: KemMode,
    pub algo_id: u8,
    pub created_at: DateTime<Utc>,
    pub previous_key_version: Option<u32>,
    pub rotation_reason: String,
    pub recipient_fingerprint: String,
    pub salt_b64: String,
    pub x25519_ephemeral_pub_b64: Option<String>,
    pub mlkem768_ciphertext_b64: Option<String>,
    pub rsa4096_wrapped_kek_b64: Option<String>,
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub user_code_required: bool,
    pub user_code_policy_id: Option<String>,
}

fn build_hybrid_kek(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    eph_pub: &[u8; 32],
    recip_pub: &[u8; 32],
    salt: &[u8],
    container_id: &[u8; 16],
    key_version: u32,
    recipient_fp: &str,
) -> Result<SecretKey32> {
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(eph_pub);
    ikm.extend_from_slice(recip_pub);

    let mut info = Vec::with_capacity(96);
    info.extend_from_slice(b"CTGRAPH-HYBRID-KEM-V1\x00");
    info.extend_from_slice(container_id);
    info.extend_from_slice(&key_version.to_be_bytes());
    info.extend_from_slice(recipient_fp.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut kek = [0u8; 32];
    hk.expand(&info, &mut kek)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    ikm.zeroize();
    Ok(SecretKey32(kek))
}

fn envelope_aad(container_id: &[u8; 16], key_version: u32, recipient_fp: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"CTGRAPH-DEK-WRAP-V1\x00");
    aad.extend_from_slice(container_id);
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(recipient_fp.as_bytes());
    aad
}

/// Encapsulate a container DEK into a versioned `KeyEnvelope` using ONLY the recipient's public key.
pub fn wrap_dek_for_recipient(
    dek: &SecretKey32,
    recipient: &PublicKeyBundle,
    container_id: &[u8; 16],
    key_version: u32,
    previous_key_version: Option<u32>,
    rotation_reason: impl Into<String>,
    kem_mode: KemMode,
    user_code_policy_id: Option<String>,
) -> Result<KeyEnvelope> {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = envelope_aad(container_id, key_version, &recipient.fingerprint);

    match kem_mode {
        KemMode::HybridX25519MlKem768 => {
            let x_pk_bytes: [u8; 32] = B64
                .decode(&recipient.x25519_pub_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid X25519 public key length".into()))?;
            let x_recip_pub = X25519Public::from(x_pk_bytes);

            let eph_sk = X25519Secret::random_from_rng(OsRng);
            let eph_pk = X25519Public::from(&eph_sk);
            let ss_x = eph_sk.diffie_hellman(&x_recip_pub);

            let ek_raw = B64
                .decode(&recipient.mlkem768_pub_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let ek_arr = ek_raw
                .as_slice()
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid ML-KEM-768 public key".into()))?;
            let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_arr);
            let (ct_mlkem, ss_mlkem) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| CtgraphError::CryptoError("ML-KEM-768 encapsulation failed".into()))?;

            let ss_mlkem_bytes: [u8; 32] = ss_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid ML-KEM shared secret".into()))?;

            let kek = build_hybrid_kek(
                ss_x.as_bytes(),
                &ss_mlkem_bytes,
                eph_pk.as_bytes(),
                x_recip_pub.as_bytes(),
                &salt,
                container_id,
                key_version,
                &recipient.fingerprint,
            )?;

            let wrapped = aead_encrypt(
                CipherAlgorithm::Aes256Gcm,
                &kek,
                &nonce,
                dek.as_bytes(),
                &aad,
            )?;

            Ok(KeyEnvelope {
                key_version,
                status: "active".into(),
                kem_mode,
                algo_id: CipherAlgorithm::Aes256Gcm as u8,
                created_at: Utc::now(),
                previous_key_version,
                rotation_reason: rotation_reason.into(),
                recipient_fingerprint: recipient.fingerprint.clone(),
                salt_b64: B64.encode(salt),
                x25519_ephemeral_pub_b64: Some(B64.encode(eph_pk.as_bytes())),
                mlkem768_ciphertext_b64: Some(B64.encode(ct_mlkem.as_slice())),
                rsa4096_wrapped_kek_b64: None,
                nonce_b64: B64.encode(nonce),
                wrapped_dek_b64: B64.encode(wrapped),
                user_code_required: user_code_policy_id.is_some(),
                user_code_policy_id,
            })
        }
        KemMode::Rsa4096Legacy => {
            let pem = recipient.rsa4096_spki_pem.as_deref().ok_or_else(|| {
                CtgraphError::CryptoError("recipient bundle has no RSA-4096 public key".into())
            })?;
            let rsa_pk = RsaPublicKey::from_public_key_pem(pem)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let kek = SecretKey32::random();
            let wrapped_kek = rsa_pk
                .encrypt(&mut OsRng, Oaep::new::<Sha256>(), kek.as_bytes())
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let wrapped = aead_encrypt(
                CipherAlgorithm::Aes256Gcm,
                &kek,
                &nonce,
                dek.as_bytes(),
                &aad,
            )?;
            Ok(KeyEnvelope {
                key_version,
                status: "active".into(),
                kem_mode,
                algo_id: CipherAlgorithm::Aes256Gcm as u8,
                created_at: Utc::now(),
                previous_key_version,
                rotation_reason: rotation_reason.into(),
                recipient_fingerprint: recipient.fingerprint.clone(),
                salt_b64: B64.encode(salt),
                x25519_ephemeral_pub_b64: None,
                mlkem768_ciphertext_b64: None,
                rsa4096_wrapped_kek_b64: Some(B64.encode(wrapped_kek)),
                nonce_b64: B64.encode(nonce),
                wrapped_dek_b64: B64.encode(wrapped),
                user_code_required: user_code_policy_id.is_some(),
                user_code_policy_id,
            })
        }
    }
}

/// Unwrap a `KeyEnvelope` using the authorized `PrivateKeyBundle`.
/// Public keys alone cannot perform this operation.
pub fn unwrap_dek_with_private_key(
    envelope: &KeyEnvelope,
    private: &PrivateKeyBundle,
    container_id: &[u8; 16],
) -> Result<SecretKey32> {
    if !bool::from(
        envelope
            .recipient_fingerprint
            .as_bytes()
            .ct_eq(private.fingerprint.as_bytes()),
    ) {
        return Err(CtgraphError::AccessDenied(
            "private key fingerprint does not match key envelope recipient".into(),
        ));
    }
    if envelope.status == "revoked" {
        return Err(CtgraphError::KeyUnavailable(envelope.key_version));
    }

    let salt = B64
        .decode(&envelope.salt_b64)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    let nonce = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    let wrapped_dek = B64
        .decode(&envelope.wrapped_dek_b64)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
    let aad = envelope_aad(
        container_id,
        envelope.key_version,
        &envelope.recipient_fingerprint,
    );

    let kek = match envelope.kem_mode {
        KemMode::HybridX25519MlKem768 => {
            let x_sk_bytes: [u8; 32] = B64
                .decode(&private.x25519_secret_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid X25519 secret".into()))?;
            let x_sk = X25519Secret::from(x_sk_bytes);
            let x_recip_pub = X25519Public::from(&x_sk);

            let eph_b64 = envelope
                .x25519_ephemeral_pub_b64
                .as_deref()
                .ok_or_else(|| CtgraphError::MalformedContainer("missing x25519 eph pub".into()))?;
            let eph_bytes: [u8; 32] = B64
                .decode(eph_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
                .try_into()
                .map_err(|_| CtgraphError::MalformedContainer("bad x25519 eph pub".into()))?;
            let eph_pub = X25519Public::from(eph_bytes);
            let ss_x = x_sk.diffie_hellman(&eph_pub);

            let dk_raw = B64
                .decode(&private.mlkem768_dk_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let dk_arr = dk_raw
                .as_slice()
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid ML-KEM-768 decaps key".into()))?;
            let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&dk_arr);

            let ct_b64 = envelope
                .mlkem768_ciphertext_b64
                .as_deref()
                .ok_or_else(|| CtgraphError::MalformedContainer("missing ML-KEM ct".into()))?;
            let ct_raw = B64
                .decode(ct_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let ct_arr = ct_raw
                .as_slice()
                .try_into()
                .map_err(|_| CtgraphError::MalformedContainer("invalid ML-KEM ct".into()))?;
            let ss_mlkem = dk
                .decapsulate(&ct_arr)
                .map_err(|_| CtgraphError::CryptoError("ML-KEM decapsulation failed".into()))?;
            let ss_mlkem_bytes: [u8; 32] = ss_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CtgraphError::CryptoError("invalid ML-KEM shared secret".into()))?;

            build_hybrid_kek(
                ss_x.as_bytes(),
                &ss_mlkem_bytes,
                eph_pub.as_bytes(),
                x_recip_pub.as_bytes(),
                &salt,
                container_id,
                envelope.key_version,
                &envelope.recipient_fingerprint,
            )?
        }
        KemMode::Rsa4096Legacy => {
            let priv_pem = private.rsa4096_pkcs8_pem.as_deref().ok_or_else(|| {
                CtgraphError::AccessDenied("private key bundle has no RSA-4096 key".into())
            })?;
            let rsa_sk = RsaPrivateKey::from_pkcs8_pem(priv_pem)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let wrapped_kek_b64 = envelope
                .rsa4096_wrapped_kek_b64
                .as_deref()
                .ok_or_else(|| CtgraphError::MalformedContainer("missing RSA wrapped KEK".into()))?;
            let wrapped_kek = B64
                .decode(wrapped_kek_b64)
                .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
            let raw_kek = rsa_sk
                .decrypt(Oaep::new::<Sha256>(), &wrapped_kek)
                .map_err(|_| CtgraphError::AccessDenied("RSA-4096 unwrap failed".into()))?;
            SecretKey32::from_slice(&raw_kek)?
        }
    };

    let dek_bytes = aead_decrypt(
        CipherAlgorithm::Aes256Gcm,
        &kek,
        &nonce,
        &wrapped_dek,
        &aad,
    )?;
    SecretKey32::from_slice(&dek_bytes)
}

/// Sign manifest + integrity root using Ed25519.
pub fn sign_manifest(
    private: &PrivateKeyBundle,
    manifest_canonical_json: &[u8],
    integrity_root_hex: &str,
) -> Result<Vec<u8>> {
    let seed: [u8; 32] = B64
        .decode(&private.ed25519_seed_b64)
        .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
        .try_into()
        .map_err(|_| CtgraphError::CryptoError("invalid Ed25519 seed".into()))?;
    let sk = SigningKey::from_bytes(&seed);
    let msg = manifest_signing_message(manifest_canonical_json, integrity_root_hex);
    let sig = sk.sign(&msg);
    Ok(sig.to_bytes().to_vec())
}

/// Verify Ed25519 manifest signature using only the trusted `PublicKeyBundle`.
pub fn verify_manifest_signature(
    public: &PublicKeyBundle,
    manifest_canonical_json: &[u8],
    integrity_root_hex: &str,
    signature_bytes: &[u8],
) -> Result<()> {
    let vk_bytes: [u8; 32] = B64
        .decode(&public.ed25519_pub_b64)
        .map_err(|e| CtgraphError::SignatureInvalid(e.to_string()))?
        .try_into()
        .map_err(|_| CtgraphError::SignatureInvalid("invalid Ed25519 public key".into()))?;
    let vk = VerifyingKey::from_bytes(&vk_bytes)
        .map_err(|e| CtgraphError::SignatureInvalid(e.to_string()))?;
    let sig_arr: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| CtgraphError::SignatureInvalid("invalid signature length".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = manifest_signing_message(manifest_canonical_json, integrity_root_hex);
    vk.verify(&msg, &sig)
        .map_err(|_| CtgraphError::SignatureInvalid("Ed25519 manifest signature invalid".into()))
}

fn manifest_signing_message(manifest_canonical_json: &[u8], integrity_root_hex: &str) -> Vec<u8> {
    let manifest_hash = Sha256::digest(manifest_canonical_json);
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"CTGRAPH-MANIFEST-V1\x00");
    msg.extend_from_slice(&manifest_hash);
    msg.extend_from_slice(integrity_root_hex.as_bytes());
    msg
}

/// Rate-limited, Argon2id-hashed, expiring, operation-bound user authorization code policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCodePolicy {
    pub policy_id: String,
    pub account_id: String,
    pub operation_scope: String,
    pub argon2_hash: String,
    pub expires_at: DateTime<Utc>,
    pub max_attempts: u32,
    pub failed_attempts: u32,
    pub locked_until: Option<DateTime<Utc>>,
}

impl UserCodePolicy {
    /// Create a new user authorization code policy. Plaintext code is never stored.
    pub fn create(
        policy_id: impl Into<String>,
        account_id: impl Into<String>,
        operation_scope: impl Into<String>,
        code: &str,
        ttl_seconds: i64,
        max_attempts: u32,
    ) -> Result<Self> {
        let policy_id = policy_id.into();
        let account_id = account_id.into();
        let operation_scope = operation_scope.into();
        let bound_input = format!("{account_id}:{operation_scope}:{code}");
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(bound_input.as_bytes(), &salt)
            .map_err(|e| CtgraphError::CryptoError(e.to_string()))?
            .to_string();
        Ok(Self {
            policy_id,
            account_id,
            operation_scope,
            argon2_hash: hash,
            expires_at: Utc::now() + Duration::seconds(ttl_seconds),
            max_attempts: max_attempts.max(1),
            failed_attempts: 0,
            locked_until: None,
        })
    }

    /// Verify a candidate code against expiry, account/operation binding, and brute-force rate limit.
    pub fn verify(
        &mut self,
        account_id: &str,
        operation_scope: &str,
        candidate_code: &str,
    ) -> Result<()> {
        let now = Utc::now();
        if let Some(until) = self.locked_until {
            if now < until {
                let remaining = (until - now).num_seconds().max(1) as u64;
                return Err(CtgraphError::RateLimited {
                    retry_after_secs: remaining,
                });
            }
        }
        if now > self.expires_at {
            return Err(CtgraphError::UserCodeRejected(
                "user authorization code expired".into(),
            ));
        }
        if self.account_id != account_id || self.operation_scope != operation_scope {
            return Err(CtgraphError::UserCodeRejected(
                "user authorization code not bound to this account/operation".into(),
            ));
        }

        let bound_input = format!("{account_id}:{operation_scope}:{candidate_code}");
        let parsed = PasswordHash::new(&self.argon2_hash)
            .map_err(|e| CtgraphError::CryptoError(e.to_string()))?;
        if Argon2::default()
            .verify_password(bound_input.as_bytes(), &parsed)
            .is_ok()
        {
            self.failed_attempts = 0;
            self.locked_until = None;
            return Ok(());
        }

        self.failed_attempts += 1;
        if self.failed_attempts >= self.max_attempts {
            let exp = (self.failed_attempts - self.max_attempts).min(6);
            let lock_secs = 30i64 * (1i64 << exp);
            self.locked_until = Some(now + Duration::seconds(lock_secs));
        }
        Err(CtgraphError::UserCodeRejected(
            "invalid user authorization code".into(),
        ))
    }
}
