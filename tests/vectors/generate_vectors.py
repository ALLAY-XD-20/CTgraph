"""Generate deterministic cross-language test vectors for Rust, Python, and Node.js."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from timeswap_ctgraph.container import (
    CreateContainerOptions,
    compute_merkle_root,
    create_container,
)
from timeswap_ctgraph.openssl_backend import (
    CipherAlgorithm,
    aead_encrypt,
    derive_chunk_key,
    derive_metadata_key,
    generate_identity_keypair,
)


def main() -> None:
    dek = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    cid = uuid.UUID("11111111-2222-4333-8444-555555555555").bytes
    chunk_key_aes = derive_chunk_key(dek, 1, 1, 1, CipherAlgorithm.AES_256_GCM)
    meta_key = derive_metadata_key(dek, cid, 1)

    nonce12 = bytes.fromhex("000102030405060708090a0b")
    nonce24 = bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")
    aad = b"CTGRAPH-KAT-AAD"
    pt = b"TIME-SWAP cross-language deterministic vector"

    ct_aes = aead_encrypt(CipherAlgorithm.AES_256_GCM, chunk_key_aes, nonce12, pt, aad)
    ct_chacha = aead_encrypt(CipherAlgorithm.CHACHA20_POLY1305, chunk_key_aes, nonce12, pt, aad)
    ct_xchacha = aead_encrypt(CipherAlgorithm.XCHACHA20_POLY1305, chunk_key_aes, nonce24, pt, aad)

    merkle = compute_merkle_root({
        "encrypted_data/file_0001/chunk_000001.bin": hashlib.sha256(ct_aes).hexdigest(),
        "metadata.bin": hashlib.sha256(b"meta").hexdigest(),
    })

    pub, priv = generate_identity_keypair("vector-test", include_rsa4096=False)
    out_dir = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        sample = Path(td) / "sample.txt"
        sample.write_bytes(pt)
        ctg_path = out_dir / "sample_vector.CTgraph"
        manifest = create_container(
            ctg_path,
            [("sample.txt", sample)],
            pub,
            priv,
            CreateContainerOptions(cipher=CipherAlgorithm.AES_256_GCM, chunk_size=1024),
        )

    vectors = {
        "dek_hex": dek.hex(),
        "container_id_uuid": "11111111-2222-4333-8444-555555555555",
        "chunk_key_v1_f1_c1_aes_hex": chunk_key_aes.hex(),
        "meta_key_v1_hex": meta_key.hex(),
        "nonce12_hex": nonce12.hex(),
        "nonce24_hex": nonce24.hex(),
        "aad_hex": aad.hex(),
        "plaintext_hex": pt.hex(),
        "ct_aes256_gcm_hex": ct_aes.hex(),
        "ct_chacha20_poly1305_hex": ct_chacha.hex(),
        "ct_xchacha20_poly1305_hex": ct_xchacha.hex(),
        "merkle_root_hex": merkle,
        "sample_container_manifest": manifest,
        "sample_public_key": pub.to_dict(),
    }
    (out_dir / "ctgraph_vectors.json").write_text(json.dumps(vectors, indent=2), encoding="utf-8")
    print("Generated cross-language vectors:", out_dir / "ctgraph_vectors.json")


if __name__ == "__main__":
    main()
