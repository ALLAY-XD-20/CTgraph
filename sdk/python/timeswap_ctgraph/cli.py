"""Command-line interface for TIME-SWAP .CTgraph (Python SDK)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import List, Optional

from .anti_clone import ContainerIdentityRegistry, verify_container_authenticity
from .container import CreateContainerOptions, create_container, inspect_container
from .erasure import ErasureConfig
from .openssl_backend import (
    CipherAlgorithm,
    PublicKeyBundle,
    generate_identity_keypair,
    protect_private_key_bundle,
    unlock_private_key_bundle,
)
from .recovery import recover_container
from .rotation import rotate_container_key


def _prompt_passphrase(arg_val: Optional[str], label: str = "Passphrase") -> str:
    if arg_val is not None:
        return arg_val
    return getpass.getpass(f"{label}: ")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ctgraph-py", description="TIME-SWAP .CTgraph CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate hybrid PQ/classical identity keys")
    p_kg.add_argument("--key-id", default="default")
    p_kg.add_argument("--pub-out", required=True)
    p_kg.add_argument("--priv-out", required=True)
    p_kg.add_argument("--passphrase", default=None)
    p_kg.add_argument("--rsa4096", action="store_true")

    p_cr = sub.add_parser("create", help="Create an encrypted .CTgraph container")
    p_cr.add_argument("--out", required=True)
    p_cr.add_argument("--pub-key", required=True)
    p_cr.add_argument("--signer-priv", default=None)
    p_cr.add_argument("--signer-passphrase", default=None)
    p_cr.add_argument("--cipher", default="aes-256-gcm", choices=["aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"])
    p_cr.add_argument("--kem", default="hybrid-x25519-mlkem768", choices=["hybrid-x25519-mlkem768", "rsa-4096-legacy"])
    p_cr.add_argument("--chunk-size", type=int, default=1024 * 1024)
    p_cr.add_argument("--data-shards", type=int, default=4)
    p_cr.add_argument("--parity-shards", type=int, default=2)
    p_cr.add_argument("inputs", nargs="+")

    p_in = sub.add_parser("inspect", help="Inspect and verify .CTgraph (public-key-only safe)")
    p_in.add_argument("container")
    p_in.add_argument("--trusted-pub", default=None)

    p_vf = sub.add_parser("verify", help="Verify .CTgraph integrity and signature")
    p_vf.add_argument("container")
    p_vf.add_argument("--trusted-pub", required=True)

    p_rc = sub.add_parser("recover", help="Recover and decrypt .CTgraph with authorized private key")
    p_rc.add_argument("container")
    p_rc.add_argument("--out-dir", required=True)
    p_rc.add_argument("--priv-key", default=None)
    p_rc.add_argument("--passphrase", default=None)
    p_rc.add_argument("--trusted-pub", default=None)

    p_rt = sub.add_parser("rotate", help="Atomically rotate .CTgraph key version")
    p_rt.add_argument("container")
    p_rt.add_argument("--journal", required=True)
    p_rt.add_argument("--pub-key", required=True)
    p_rt.add_argument("--signer-priv", default=None)
    p_rt.add_argument("--signer-passphrase", default=None)
    p_rt.add_argument("--reason", default="administrator_requested")

    p_ep = sub.add_parser("export-public", help="Validate encrypted private key and display fingerprint")
    p_ep.add_argument("--priv-key", required=True)
    p_ep.add_argument("--passphrase", default=None)

    p_ac = sub.add_parser("verify-authenticity", help="Run anti-clone authenticity check (offline)")
    p_ac.add_argument("container")
    p_ac.add_argument("--registry", required=True)
    p_ac.add_argument("--trusted-pub", default=None)
    p_ac.add_argument("--quarantine-dir", default=None)
    p_ac.add_argument("--register", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "keygen":
        pw = _prompt_passphrase(args.passphrase)
        pub, priv = generate_identity_keypair(args.key_id, args.rsa4096)
        Path(args.pub_out).write_text(json.dumps(pub.to_dict(), indent=2), encoding="utf-8")
        Path(args.priv_out).write_bytes(protect_private_key_bundle(priv, pw))
        print(json.dumps({"ok": True, "fingerprint": pub.fingerprint, "pub_out": args.pub_out, "priv_out": args.priv_out}))
        return 0

    if args.cmd == "create":
        pub = PublicKeyBundle.from_dict(json.loads(Path(args.pub_key).read_text(encoding="utf-8")))
        signer = None
        if args.signer_priv:
            spw = _prompt_passphrase(args.signer_passphrase, "Signer passphrase")
            signer = unlock_private_key_bundle(Path(args.signer_priv).read_bytes(), spw)
        opts = CreateContainerOptions(
            cipher=CipherAlgorithm.from_slug(args.cipher),
            kem_mode=args.kem,
            chunk_size=args.chunk_size,
            erasure=ErasureConfig(args.data_shards, args.parity_shards),
        )
        files = [(Path(p).name, p) for p in args.inputs]
        manifest = create_container(args.out, files, pub, signer, opts)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.cmd in ("inspect", "verify"):
        trusted = (
            PublicKeyBundle.from_dict(json.loads(Path(args.trusted_pub).read_text(encoding="utf-8")))
            if args.trusted_pub
            else None
        )
        rep = inspect_container(args.container, trusted)
        print(json.dumps(rep, indent=2))
        return 0 if rep["integrity_valid"] and (args.cmd != "verify" or rep["signature_status"] == "verified") else 2

    if args.cmd == "recover":
        priv = None
        if args.priv_key:
            pw = _prompt_passphrase(args.passphrase)
            priv = unlock_private_key_bundle(Path(args.priv_key).read_bytes(), pw)
        trusted = (
            PublicKeyBundle.from_dict(json.loads(Path(args.trusted_pub).read_text(encoding="utf-8")))
            if args.trusted_pub
            else None
        )
        rep = recover_container(args.container, args.out_dir, priv, trusted)
        print(json.dumps(rep.to_dict(), indent=2))
        return 0

    if args.cmd == "rotate":
        pub = PublicKeyBundle.from_dict(json.loads(Path(args.pub_key).read_text(encoding="utf-8")))
        signer = None
        if args.signer_priv:
            spw = _prompt_passphrase(args.signer_passphrase, "Signer passphrase")
            signer = unlock_private_key_bundle(Path(args.signer_priv).read_bytes(), spw)
        manifest = rotate_container_key(args.container, args.journal, pub, signer, args.reason)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.cmd == "export-public":
        pw = _prompt_passphrase(args.passphrase)
        priv = unlock_private_key_bundle(Path(args.priv_key).read_bytes(), pw)
        print(json.dumps({"ok": True, "key_id": priv.key_id, "fingerprint": priv.fingerprint}))
        return 0

    if args.cmd == "verify-authenticity":
        reg = ContainerIdentityRegistry(args.registry)
        trusted = []
        if args.trusted_pub:
            pk = PublicKeyBundle.from_dict(json.loads(Path(args.trusted_pub).read_text(encoding="utf-8")))
            reg.trust_public_key(pk)
            trusted.append(pk)
        rep = verify_container_authenticity(
            args.container,
            registry=reg,
            trusted_public_keys=trusted or None,
            quarantine_dir=args.quarantine_dir,
        )
        if args.register and rep.authentic:
            manifest = inspect_container(args.container)["manifest"]
            reg.register_genuine_container(args.container, rep, manifest["updated_at"])
        print(json.dumps(rep.to_dict(), indent=2))
        return 0 if rep.authentic else 3

    return 1


if __name__ == "__main__":
    sys.exit(main())
