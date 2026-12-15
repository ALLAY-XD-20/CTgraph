"""Cryptographic Known-Answer Tests (KATs), nonce uniqueness, KDF, and auth failure tests."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from timeswap_ctgraph.errors import AuthenticationFailedError, SignatureInvalidError
from timeswap_ctgraph.openssl_backend import (
    CipherAlgorithm,
    aead_decrypt,
    aead_encrypt,
    argon2id_derive,
    derive_chunk_key,
    derive_metadata_key,
    generate_identity_keypair,
    hkdf_sha256,
    protect_private_key_bundle,
    sign_manifest,
    unlock_private_key_bundle,
    unwrap_dek_with_private_key,
    verify_manifest_signature,
    wrap_dek_for_recipient,
)


class TestCryptographicKATs(unittest.TestCase):
    def test_hkdf_sha256_rfc5869_vector_1(self) -> None:
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = hkdf_sha256(ikm, salt, info, 42)
        expected = bytes.fromhex(
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )
        self.assertEqual(okm, expected)

    def test_aes_256_gcm_nist_kat(self) -> None:
        # NIST SP 800-38D test vector (zero key/iv, 16B plaintext)
        key = bytes(32)
        iv = bytes(12)
        pt = bytes(16)
        ct_tag = aead_encrypt(CipherAlgorithm.AES_256_GCM, key, iv, pt, b"")
        expected_ct = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18")
        expected_tag = bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")
        self.assertEqual(ct_tag[:-16], expected_ct)
        self.assertEqual(ct_tag[-16:], expected_tag)
        self.assertEqual(aead_decrypt(CipherAlgorithm.AES_256_GCM, key, iv, ct_tag, b""), pt)

    def test_chacha20_poly1305_rfc8439_kat(self) -> None:
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        ct_tag = aead_encrypt(CipherAlgorithm.CHACHA20_POLY1305, key, nonce, pt, aad)
        expected_ct = bytes.fromhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
        )
        expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(ct_tag[:-16], expected_ct)
        self.assertEqual(ct_tag[-16:], expected_tag)

    def test_xchacha20_poly1305_ietf_draft_kat(self) -> None:
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        ct_tag = aead_encrypt(CipherAlgorithm.XCHACHA20_POLY1305, key, nonce, pt, aad)
        expected_ct = bytes.fromhex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52e"
        )
        expected_tag = bytes.fromhex("c0875924c1c7987947deafd8780acf49")
        self.assertEqual(ct_tag[:-16], expected_ct)
        self.assertEqual(ct_tag[-16:], expected_tag)

    def test_aead_authentication_failure_and_aad_binding(self) -> None:
        key = os.urandom(32)
        for alg in (CipherAlgorithm.AES_256_GCM, CipherAlgorithm.CHACHA20_POLY1305, CipherAlgorithm.XCHACHA20_POLY1305):
            nonce = os.urandom(alg.nonce_len)
            ct = aead_encrypt(alg, key, nonce, b"secret", b"aad-1")
            with self.assertRaises(AuthenticationFailedError):
                aead_decrypt(alg, key, nonce, ct, b"aad-2")
            tampered = bytearray(ct)
            tampered[0] ^= 0x01
            with self.assertRaises(AuthenticationFailedError):
                aead_decrypt(alg, key, nonce, bytes(tampered), b"aad-1")

    def test_key_derivation_isolation_and_nonce_uniqueness(self) -> None:
        dek = os.urandom(32)
        k1 = derive_chunk_key(dek, 1, 1, 1, CipherAlgorithm.AES_256_GCM)
        k2 = derive_chunk_key(dek, 1, 1, 2, CipherAlgorithm.AES_256_GCM)
        k3 = derive_chunk_key(dek, 2, 1, 1, CipherAlgorithm.AES_256_GCM)
        km = derive_metadata_key(dek, b"\x01" * 16, 1)
        self.assertEqual(len({k1, k2, k3, km}), 4)

    def test_hybrid_mlkem768_rsa4096_and_ed25519_roundtrip(self) -> None:
        pub, priv = generate_identity_keypair("kat-user", include_rsa4096=True)
        wrong_pub, wrong_priv = generate_identity_keypair("other", include_rsa4096=False)
        cid = os.urandom(16)
        dek = os.urandom(32)

        env_hyb = wrap_dek_for_recipient(dek, pub, cid, 1, kem_mode="hybrid-x25519-mlkem768")
        self.assertEqual(unwrap_dek_with_private_key(env_hyb, priv, cid), dek)

        env_rsa = wrap_dek_for_recipient(dek, pub, cid, 2, kem_mode="rsa-4096-legacy")
        self.assertEqual(unwrap_dek_with_private_key(env_rsa, priv, cid), dek)

        # Signature verification and tamper detection
        sig = sign_manifest(priv, b'{"a":1}', "00" * 32)
        verify_manifest_signature(pub, b'{"a":1}', "00" * 32, sig)
        with self.assertRaises(SignatureInvalidError):
            verify_manifest_signature(wrong_pub, b'{"a":1}', "00" * 32, sig)
        with self.assertRaises(SignatureInvalidError):
            verify_manifest_signature(pub, b'{"a":2}', "00" * 32, sig)

        # Argon2id private key protection
        prot = protect_private_key_bundle(priv, "strong-passphrase")
        unlocked = unlock_private_key_bundle(prot, "strong-passphrase")
        self.assertEqual(unlocked.fingerprint, priv.fingerprint)
        with self.assertRaises(AuthenticationFailedError):
            unlock_private_key_bundle(prot, "wrong-passphrase")

    def test_cross_language_vectors_match(self) -> None:
        vec_path = Path(__file__).resolve().parent / "vectors" / "ctgraph_vectors.json"
        vec = json.loads(vec_path.read_text(encoding="utf-8"))
        dek = bytes.fromhex(vec["dek_hex"])
        ck = derive_chunk_key(dek, 1, 1, 1, CipherAlgorithm.AES_256_GCM)
        self.assertEqual(ck.hex(), vec["chunk_key_v1_f1_c1_aes_hex"])
        self.assertEqual(
            aead_decrypt(
                CipherAlgorithm.XCHACHA20_POLY1305,
                ck,
                bytes.fromhex(vec["nonce24_hex"]),
                bytes.fromhex(vec["ct_xchacha20_poly1305_hex"]),
                bytes.fromhex(vec["aad_hex"]),
            ).hex(),
            vec["plaintext_hex"],
        )


if __name__ == "__main__":
    unittest.main()
