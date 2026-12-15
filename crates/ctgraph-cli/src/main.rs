//! Command-line interface for TIME-SWAP `.CTgraph`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ctgraph_core::{
    create_container, inspect_container, protect_private_key_bundle, recover_container,
    rotate_container_key, unlock_private_key_bundle, verify_container_authenticity,
    CipherAlgorithm, ContainerIdentityRegistry, CreateContainerOptions, IdentityKeyPair,
    InputFileSpec, KemMode, PublicKeyBundle, RotationReason,
};

#[derive(Parser)]
#[command(name = "ctgraph", version, about = "TIME-SWAP .CTgraph cryptographic container CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Keygen {
        #[arg(long, default_value = "default")]
        key_id: String,
        #[arg(long)]
        pub_out: PathBuf,
        #[arg(long)]
        priv_out: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long, default_value_t = false)]
        rsa4096: bool,
    },
    Create {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pub_key: PathBuf,
        #[arg(long)]
        signer_priv: Option<PathBuf>,
        #[arg(long)]
        signer_passphrase: Option<String>,
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    Inspect {
        container: PathBuf,
        #[arg(long)]
        trusted_pub: Option<PathBuf>,
    },
    Recover {
        container: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        priv_key: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        trusted_pub: Option<PathBuf>,
    },
    Rotate {
        container: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        pub_key: PathBuf,
        #[arg(long)]
        signer_priv: Option<PathBuf>,
        #[arg(long)]
        signer_passphrase: Option<String>,
    },
    ExportPublic {
        #[arg(long)]
        priv_key: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        out: PathBuf,
    },
    VerifyAuthenticity {
        container: PathBuf,
        #[arg(long)]
        registry: PathBuf,
        #[arg(long)]
        trusted_pub: Option<PathBuf>,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Keygen {
            key_id,
            pub_out,
            priv_out,
            passphrase,
            rsa4096,
        } => {
            let kp = IdentityKeyPair::generate(key_id, rsa4096)?;
            std::fs::write(&pub_out, serde_json::to_vec_pretty(&kp.public)?)?;
            let enc_priv = protect_private_key_bundle(&kp.private, &passphrase)?;
            std::fs::write(&priv_out, enc_priv)?;
            println!(
                "{}",
                serde_json::json!({"ok":true,"fingerprint":kp.public.fingerprint,"pub":pub_out,"priv":priv_out})
            );
        }
        Command::Create {
            out,
            pub_key,
            signer_priv,
            signer_passphrase,
            cipher,
            inputs,
        } => {
            let recip: PublicKeyBundle = serde_json::from_slice(&std::fs::read(pub_key)?)?;
            let signer = match (signer_priv, signer_passphrase) {
                (Some(p), Some(pass)) => {
                    Some(unlock_private_key_bundle(&std::fs::read(p)?, &pass)?)
                }
                _ => None,
            };
            let alg = match cipher.as_str() {
                "aes-256-gcm" => CipherAlgorithm::Aes256Gcm,
                "chacha20-poly1305" => CipherAlgorithm::ChaCha20Poly1305,
                "xchacha20-poly1305" => CipherAlgorithm::XChaCha20Poly1305,
                other => return Err(format!("unknown cipher: {other}").into()),
            };
            let specs: Vec<InputFileSpec> = inputs
                .iter()
                .map(|p| InputFileSpec {
                    relative_path: p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    disk_path: p.clone(),
                })
                .collect();
            let mut opts = CreateContainerOptions::default();
            opts.cipher = alg;
            opts.kem_mode = KemMode::HybridX25519MlKem768;
            let manifest = create_container(&out, &specs, &recip, signer.as_ref(), &opts)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Inspect {
            container,
            trusted_pub,
        } => {
            let pub_bundle: Option<PublicKeyBundle> = match trusted_pub {
                Some(p) => Some(serde_json::from_slice(&std::fs::read(p)?)?),
                None => None,
            };
            let report = inspect_container(&container, pub_bundle.as_ref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Recover {
            container,
            out_dir,
            priv_key,
            passphrase,
            trusted_pub,
        } => {
            let priv_bundle = match (priv_key, passphrase) {
                (Some(p), Some(pass)) => {
                    Some(unlock_private_key_bundle(&std::fs::read(p)?, &pass)?)
                }
                _ => None,
            };
            let pub_bundle: Option<PublicKeyBundle> = match trusted_pub {
                Some(p) => Some(serde_json::from_slice(&std::fs::read(p)?)?),
                None => None,
            };
            let report = recover_container(
                &container,
                &out_dir,
                priv_bundle.as_ref(),
                pub_bundle.as_ref(),
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Rotate {
            container,
            journal,
            pub_key,
            signer_priv,
            signer_passphrase,
        } => {
            let recip: PublicKeyBundle = serde_json::from_slice(&std::fs::read(pub_key)?)?;
            let signer = match (signer_priv, signer_passphrase) {
                (Some(p), Some(pass)) => {
                    Some(unlock_private_key_bundle(&std::fs::read(p)?, &pass)?)
                }
                _ => None,
            };
            let manifest = rotate_container_key(
                &container,
                &journal,
                &recip,
                signer.as_ref(),
                RotationReason::AdministratorRequested,
                false,
            )?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::ExportPublic {
            priv_key,
            passphrase,
            out,
        } => {
            let priv_bundle = unlock_private_key_bundle(&std::fs::read(priv_key)?, &passphrase)?;
            println!(
                "Private key {} unlocked; public fingerprint={}; use paired .pub.json ({out:?})",
                priv_bundle.key_id, priv_bundle.fingerprint
            );
        }
        Command::VerifyAuthenticity {
            container,
            registry,
            trusted_pub,
            quarantine_dir,
        } => {
            let mut reg = ContainerIdentityRegistry::open_or_create(&registry, None)?;
            let mut keys = Vec::new();
            if let Some(p) = trusted_pub {
                let pk: PublicKeyBundle = serde_json::from_slice(&std::fs::read(p)?)?;
                reg.trust_public_key(pk.clone())?;
                keys.push(pk);
            }
            let report = verify_container_authenticity(
                &container,
                Some(&mut reg),
                &keys,
                quarantine_dir.as_deref(),
                false,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
