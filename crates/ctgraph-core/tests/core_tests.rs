use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use ctgraph_core::{
    create_container, inspect_container, recover_container, recover_container_authenticated,
    revoke_key_version, rollback_incomplete_rotation, rotate_container_key,
    validate_archive_entry_path, verify_container_authenticity, AuthenticityClassification,
    CipherAlgorithm, ContainerIdentityRegistry, CreateContainerOptions, CtgraphError,
    IdentityKeyPair, InputFileSpec, KemMode, RotationReason, UserCodeAuth, UserCodePolicy,
};
use zip::{write::SimpleFileOptions, ZipWriter};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ctgraph_test_{name}_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_full_lifecycle_all_ciphers_and_erasure_recovery() {
    let dir = temp_dir("lifecycle");
    let kp = IdentityKeyPair::generate("alice", false).unwrap();
    let f1 = dir.join("doc.txt");
    let f2 = dir.join("bin.dat");
    fs::write(&f1, b"TIME-SWAP confidential document payload").unwrap();
    fs::write(&f2, vec![0xABu8; 4096]).unwrap();

    for cipher in [
        CipherAlgorithm::Aes256Gcm,
        CipherAlgorithm::ChaCha20Poly1305,
        CipherAlgorithm::XChaCha20Poly1305,
    ] {
        let out = dir.join(format!("test_{}.CTgraph", cipher as u8));
        let mut opts = CreateContainerOptions::default();
        opts.cipher = cipher;
        opts.chunk_size = 512;
        opts.kem_mode = KemMode::HybridX25519MlKem768;

        let inputs = vec![
            InputFileSpec {
                relative_path: "docs/doc.txt".into(),
                disk_path: f1.clone(),
            },
            InputFileSpec {
                relative_path: "blobs/bin.dat".into(),
                disk_path: f2.clone(),
            },
        ];
        create_container(&out, &inputs, &kp.public, Some(&kp.private), &opts).unwrap();

        let report = inspect_container(&out, Some(&kp.public)).unwrap();
        assert!(report.format_valid);
        assert!(report.integrity_valid);
        assert_eq!(report.signature_status, "verified");

        // Public-key-only recovery MUST fail
        let pub_only_dir = dir.join(format!("pub_only_{}", cipher as u8));
        let err = recover_container(&out, &pub_only_dir, None, Some(&kp.public), None).unwrap_err();
        assert!(matches!(err, CtgraphError::AccessDenied(_)));

        // Private-key recovery MUST succeed
        let ok_dir = dir.join(format!("ok_{}", cipher as u8));
        let rec = recover_container(&out, &ok_dir, Some(&kp.private), Some(&kp.public), None).unwrap();
        assert!(rec.success);
        assert!(rec.verified_file_hashes);
        assert_eq!(fs::read(ok_dir.join("docs/doc.txt")).unwrap(), b"TIME-SWAP confidential document payload");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rotation_retention_and_rollback() {
    let dir = temp_dir("rotation");
    let kp = IdentityKeyPair::generate("bob", false).unwrap();
    let f1 = dir.join("secret.txt");
    fs::write(&f1, b"historical version 1 data").unwrap();

    let out = dir.join("rot.CTgraph");
    let journal = dir.join("rot_journal.json");
    create_container(
        &out,
        &[InputFileSpec {
            relative_path: "secret.txt".into(),
            disk_path: f1,
        }],
        &kp.public,
        Some(&kp.private),
        &CreateContainerOptions::default(),
    )
    .unwrap();

    // Simulate interrupted rotation -> rollback
    let err = rotate_container_key(
        &out,
        &journal,
        &kp.public,
        Some(&kp.private),
        RotationReason::ScheduledInterval,
        true,
    )
    .unwrap_err();
    assert!(matches!(err, CtgraphError::RotationError(_)));
    let rolled = rollback_incomplete_rotation(&out, &journal).unwrap().unwrap();
    assert_eq!(rolled.state, "rolled_back");

    // Successful rotation to v2; historical envelope v1 must still decrypt old chunks!
    let m2 = rotate_container_key(
        &out,
        &journal,
        &kp.public,
        Some(&kp.private),
        RotationReason::AdministratorRequested,
        false,
    )
    .unwrap();
    assert_eq!(m2.active_key_version, 2);

    let out_dir = dir.join("recovered");
    let rec = recover_container(&out, &out_dir, Some(&kp.private), Some(&kp.public), None).unwrap();
    assert!(rec.success);

    // Revoking key version 1 blocks recovery of v1 chunks
    revoke_key_version(&out, 1, Some(&kp.private)).unwrap();
    let err_rev = recover_container(&out, &dir.join("rec2"), Some(&kp.private), None, None).unwrap_err();
    assert!(matches!(err_rev, CtgraphError::KeyUnavailable(1)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_zip_slip_and_user_code_rate_limit() {
    assert!(validate_archive_entry_path("../evil.txt").is_err());
    assert!(validate_archive_entry_path("/etc/passwd").is_err());
    assert!(validate_archive_entry_path("encrypted_data/file_0001/chunk_000001.bin").is_ok());

    let dir = temp_dir("zipslip");
    let bad_zip = dir.join("evil.CTgraph");
    {
        let f = File::create(&bad_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("mimetype", SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
        zw.write_all(ctgraph_core::CTGRAPH_MIMETYPE.as_bytes()).unwrap();
        zw.start_file("../../etc/cron.d/pwn", SimpleFileOptions::default()).unwrap();
        zw.write_all(b"evil").unwrap();
        zw.finish().unwrap();
    }
    assert!(inspect_container(&bad_zip, None).is_err());

    let mut policy = UserCodePolicy::create("pol-1", "acct-1", "recover", "998877", 300, 2).unwrap();
    assert!(policy.verify("acct-1", "recover", "wrong1").is_err());
    assert!(policy.verify("acct-1", "recover", "wrong2").is_err());
    let limited = policy.verify("acct-1", "recover", "998877").unwrap_err();
    assert!(matches!(limited, CtgraphError::RateLimited { .. }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_anti_clone_classification_rollback_and_quarantine() {
    let dir = temp_dir("anticlone");
    let owner = IdentityKeyPair::generate("owner", false).unwrap();
    let attacker = IdentityKeyPair::generate("attacker", false).unwrap();
    let src = dir.join("vault.txt");
    fs::write(&src, b"anti-clone protected payload").unwrap();

    let genuine = dir.join("genuine.CTgraph");
    let m1 = create_container(
        &genuine,
        &[InputFileSpec {
            relative_path: "vault.txt".into(),
            disk_path: src.clone(),
        }],
        &owner.public,
        Some(&owner.private),
        &CreateContainerOptions::default(),
    )
    .unwrap();

    let mut reg = ContainerIdentityRegistry::open_or_create(&dir.join("reg.json"), None).unwrap();
    reg.trust_public_key(owner.public.clone()).unwrap();

    let rep = verify_container_authenticity(&genuine, Some(&mut reg), &[], None, false).unwrap();
    assert!(rep.authentic);
    assert_eq!(rep.classification, AuthenticityClassification::GenuineOriginal);
    reg.register_genuine_container(&genuine, &rep, m1.updated_at).unwrap();

    // Bit-for-bit copy at a different path
    let clone_copy = dir.join("backup_copy.CTgraph");
    fs::copy(&genuine, &clone_copy).unwrap();
    let rep_clone = verify_container_authenticity(&clone_copy, Some(&mut reg), &[], None, false).unwrap();
    assert!(rep_clone.authentic);
    assert_eq!(rep_clone.classification, AuthenticityClassification::BitForBitCopyOfGenuine);

    // Unauthorized copy signed by untrusted attacker
    let unauth = dir.join("genuine_renamed_unauth.CTgraph");
    create_container(
        &unauth,
        &[InputFileSpec {
            relative_path: "vault.txt".into(),
            disk_path: src,
        }],
        &attacker.public,
        Some(&attacker.private),
        &CreateContainerOptions::default(),
    )
    .unwrap();
    let qdir = dir.join("quarantine");
    let rep_unauth = verify_container_authenticity(&unauth, Some(&mut reg), &[], Some(&qdir), false).unwrap();
    assert!(!rep_unauth.authentic);
    assert!(rep_unauth.quarantined);
    assert_eq!(rep_unauth.classification, AuthenticityClassification::UnauthorizedCopy);

    // Rollback detection after rotation
    let journal = dir.join("rot.json");
    rotate_container_key(
        &genuine,
        &journal,
        &owner.public,
        Some(&owner.private),
        RotationReason::AdministratorRequested,
        false,
    )
    .unwrap();
    let m2 = inspect_container(&genuine, Some(&owner.public)).unwrap().manifest;
    let rep_v2 = verify_container_authenticity(&genuine, Some(&mut reg), &[], None, false).unwrap();
    reg.register_genuine_container(&genuine, &rep_v2, m2.updated_at).unwrap();

    // Presenting old v1 bit-for-bit backup must trigger rollback detection
    let err = recover_container_authenticated(
        &clone_copy,
        &dir.join("out_rb"),
        Some(&owner.private),
        Some(&owner.public),
        None,
        Some(&mut reg),
        Some(&qdir),
    )
    .unwrap_err();
    assert!(matches!(err, CtgraphError::RollbackDetected(_)));
    let _ = fs::remove_dir_all(&dir);
}
