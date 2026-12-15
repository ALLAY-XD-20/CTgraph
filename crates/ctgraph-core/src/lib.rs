//! TIME-SWAP `.CTgraph` Core Cryptographic & Storage Engine.

pub mod anti_clone;
pub mod container;
pub mod crypto;
pub mod erasure;
pub mod error;
pub mod recovery;
pub mod rotation;
pub mod sync;

pub use anti_clone::{
    quarantine_container, verify_container_authenticity, AuthenticityClassification,
    AuthenticityReport, ContainerIdentityRegistry, QuarantineRecord, RegisteredContainerRecord,
    SecurityEventRecord,
};
pub use container::{
    create_container, inspect_container, read_validated_archive, validate_archive_entry_path,
    CreateContainerOptions, EncryptedCatalog, FileMetadataEntry, InputFileSpec, InspectionReport,
    IntegrityTree, Manifest, RecoveryManifest, RotationPolicy, CTGRAPH_FORMAT_VERSION,
    CTGRAPH_MIMETYPE,
};
pub use crypto::{
    aead_decrypt, aead_encrypt, derive_chunk_key, derive_metadata_key, protect_private_key_bundle,
    sign_manifest, unlock_private_key_bundle, unwrap_dek_with_private_key,
    verify_manifest_signature, wrap_dek_for_recipient, CipherAlgorithm, IdentityKeyPair, KemMode,
    KeyEnvelope, PrivateKeyBundle, PublicKeyBundle, SecretKey32, UserCodePolicy,
};
pub use erasure::{decode_parity_frame, encode_parity_frame, encode_parity_stripe, reconstruct_stripe, ErasureConfig};
pub use error::{CtgraphError, Result};
pub use recovery::{recover_container, RecoveryReport, UserCodeAuth};
pub use rotation::{
    is_time_rotation_due, revoke_key_version, rollback_incomplete_rotation, rotate_container_key,
    RotationJournalEntry, RotationReason,
};
pub use sync::{ChunkCheckpoint, ChunkTransferState, SyncJournal};
