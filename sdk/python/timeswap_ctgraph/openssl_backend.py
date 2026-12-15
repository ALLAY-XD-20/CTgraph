"""Native OpenSSL 3.5.x cryptographic backend via ctypes (`libcrypto.so.3`).

Provides standardized implementations of:
- AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 (HChaCha20 + ChaCha20-Poly1305)
- Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203)
- Legacy KEM: RSA-4096 OAEP-SHA256
- Ed25519 signatures
- HKDF-SHA256 & Argon2id
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Optional, Tuple

from .errors import (
    AccessDeniedError,
    AuthenticationFailedError,
    CryptoError,
    KeyUnavailableError,
    MalformedContainerError,
    RateLimitedError,
    SignatureInvalidError,
    UserCodeRejectedError,
)


class CipherAlgorithm(IntEnum):
    AES_256_GCM = 1
    CHACHA20_POLY1305 = 2
    XCHACHA20_POLY1305 = 3

    @property
    def nonce_len(self) -> int:
        return 24 if self == CipherAlgorithm.XCHACHA20_POLY1305 else 12

    @property
    def slug(self) -> str:
        return {
            CipherAlgorithm.AES_256_GCM: "aes-256-gcm",
            CipherAlgorithm.CHACHA20_POLY1305: "chacha20-poly1305",
            CipherAlgorithm.XCHACHA20_POLY1305: "xchacha20-poly1305",
        }[self]

    @classmethod
    def from_slug(cls, slug: str) -> "CipherAlgorithm":
        mapping = {
            "aes-256-gcm": cls.AES_256_GCM,
            "chacha20-poly1305": cls.CHACHA20_POLY1305,
            "xchacha20-poly1305": cls.XCHACHA20_POLY1305,
        }
        if slug not in mapping:
            raise MalformedContainerError(f"Unsupported cipher: {slug}")
        return mapping[slug]


class _OSSLParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


_OSSL_PARAM_UINT = 2
_OSSL_PARAM_UTF8 = 4
_OSSL_PARAM_OCTET = 5
_EVP_PKEY_PUBLIC_KEY = 0x86
_EVP_PKEY_KEYPAIR = 0x87
_EVP_CTRL_AEAD_SET_IVLEN = 0x09
_EVP_CTRL_AEAD_GET_TAG = 0x10
_EVP_CTRL_AEAD_SET_TAG = 0x11
_EVP_PKEY_CTRL_RSA_PADDING = 0x1001
_EVP_PKEY_CTRL_RSA_OAEP_MD = 0x1009
_RSA_PKCS1_OAEP_PADDING = 4


class _OpenSSL35:
    def __init__(self) -> None:
        try:
            self.lib = ctypes.CDLL("libcrypto.so.3")
        except OSError as exc:
            raise CryptoError(f"Unable to load OpenSSL 3.x libcrypto.so.3: {exc}") from exc
        self._bind()

    def _bind(self) -> None:
        L = self.lib
        L.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        L.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        L.EVP_aes_256_gcm.restype = ctypes.c_void_p
        L.EVP_chacha20_poly1305.restype = ctypes.c_void_p
        L.EVP_sha256.restype = ctypes.c_void_p
        L.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        L.EVP_EncryptInit_ex.restype = ctypes.c_int
        L.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
        L.EVP_EncryptUpdate.restype = ctypes.c_int
        L.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
        L.EVP_EncryptFinal_ex.restype = ctypes.c_int
        L.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        L.EVP_DecryptInit_ex.restype = ctypes.c_int
        L.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
        L.EVP_DecryptUpdate.restype = ctypes.c_int
        L.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
        L.EVP_DecryptFinal_ex.restype = ctypes.c_int
        L.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        L.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

        # Note: EVP_PKEY_Q_keygen is variadic in C (3 args for ML-KEM-768, 4 args for RSA + size_t bits)
        L.EVP_PKEY_Q_keygen.restype = ctypes.c_void_p
        L.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_new_raw_public_key_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
        L.EVP_PKEY_new_raw_private_key_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_PKEY_new_raw_private_key_ex.restype = ctypes.c_void_p
        L.EVP_PKEY_get_raw_public_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
        L.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
        L.EVP_PKEY_get_raw_private_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
        L.EVP_PKEY_get_raw_private_key.restype = ctypes.c_int
        L.EVP_PKEY_get_octet_string_param.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        L.EVP_PKEY_get_octet_string_param.restype = ctypes.c_int

        L.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        L.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
        L.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
        L.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
        L.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_fromdata_init.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_fromdata_init.restype = ctypes.c_int
        L.EVP_PKEY_fromdata.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.POINTER(_OSSLParam)]
        L.EVP_PKEY_fromdata.restype = ctypes.c_int

        L.EVP_PKEY_encapsulate_init.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
        L.EVP_PKEY_encapsulate_init.restype = ctypes.c_int
        L.EVP_PKEY_encapsulate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
        L.EVP_PKEY_encapsulate.restype = ctypes.c_int
        L.EVP_PKEY_decapsulate_init.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
        L.EVP_PKEY_decapsulate_init.restype = ctypes.c_int
        L.EVP_PKEY_decapsulate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_PKEY_decapsulate.restype = ctypes.c_int

        L.EVP_PKEY_derive_init.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_derive_init.restype = ctypes.c_int
        L.EVP_PKEY_derive_set_peer.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        L.EVP_PKEY_derive_set_peer.restype = ctypes.c_int
        L.EVP_PKEY_derive.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
        L.EVP_PKEY_derive.restype = ctypes.c_int

        L.EVP_MD_CTX_new.restype = ctypes.c_void_p
        L.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        L.EVP_DigestSignInit_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
        L.EVP_DigestSignInit_ex.restype = ctypes.c_int
        L.EVP_DigestSign.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_DigestSign.restype = ctypes.c_int
        L.EVP_DigestVerifyInit_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
        L.EVP_DigestVerifyInit_ex.restype = ctypes.c_int
        L.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_DigestVerify.restype = ctypes.c_int

        L.EVP_KDF_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        L.EVP_KDF_fetch.restype = ctypes.c_void_p
        L.EVP_KDF_free.argtypes = [ctypes.c_void_p]
        L.EVP_KDF_CTX_new.argtypes = [ctypes.c_void_p]
        L.EVP_KDF_CTX_new.restype = ctypes.c_void_p
        L.EVP_KDF_CTX_free.argtypes = [ctypes.c_void_p]
        L.EVP_KDF_derive.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_OSSLParam)]
        L.EVP_KDF_derive.restype = ctypes.c_int

        L.BIO_new.argtypes = [ctypes.c_void_p]
        L.BIO_new.restype = ctypes.c_void_p
        L.BIO_new_mem_buf.argtypes = [ctypes.c_char_p, ctypes.c_int]
        L.BIO_new_mem_buf.restype = ctypes.c_void_p
        L.BIO_s_mem.restype = ctypes.c_void_p
        L.BIO_free.argtypes = [ctypes.c_void_p]
        L.BIO_read.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        L.BIO_read.restype = ctypes.c_int
        L.BIO_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
        L.BIO_ctrl.restype = ctypes.c_long
        L.PEM_write_bio_PUBKEY.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        L.PEM_write_bio_PUBKEY.restype = ctypes.c_int
        L.PEM_write_bio_PrivateKey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        L.PEM_write_bio_PrivateKey.restype = ctypes.c_int
        L.PEM_read_bio_PUBKEY.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        L.PEM_read_bio_PUBKEY.restype = ctypes.c_void_p
        L.PEM_read_bio_PrivateKey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        L.PEM_read_bio_PrivateKey.restype = ctypes.c_void_p
        L.EVP_PKEY_encrypt_init.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_encrypt_init.restype = ctypes.c_int
        L.EVP_PKEY_encrypt.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_PKEY_encrypt.restype = ctypes.c_int
        L.EVP_PKEY_decrypt_init.argtypes = [ctypes.c_void_p]
        L.EVP_PKEY_decrypt_init.restype = ctypes.c_int
        L.EVP_PKEY_decrypt.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
        L.EVP_PKEY_decrypt.restype = ctypes.c_int
        L.EVP_PKEY_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        L.EVP_PKEY_CTX_ctrl.restype = ctypes.c_int


_OSSL = _OpenSSL35()


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """RFC draft-irtf-cfrg-xchacha HChaCha20 subkey derivation."""
    if len(key) != 32 or len(nonce16) != 16:
        raise CryptoError("HChaCha20 requires 32-byte key and 16-byte nonce")
    state = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def _evp_aead_encrypt(cipher_ptr: int, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    L = _OSSL.lib
    ctx = L.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoError("EVP_CIPHER_CTX_new failed")
    try:
        if L.EVP_EncryptInit_ex(ctx, cipher_ptr, None, None, None) != 1:
            raise CryptoError("EVP_EncryptInit_ex failed")
        if L.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) != 1:
            raise CryptoError("EVP_CTRL_AEAD_SET_IVLEN failed")
        if L.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise CryptoError("EVP_EncryptInit_ex key/nonce failed")

        out_len = ctypes.c_int(0)
        if aad:
            if L.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise CryptoError("AEAD AAD update failed")

        ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_written = 0
        if plaintext:
            if L.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
                raise CryptoError("AEAD EncryptUpdate failed")
            ct_written = out_len.value

        fin_buf = ctypes.create_string_buffer(16)
        if L.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len)) != 1:
            raise CryptoError("AEAD EncryptFinal_ex failed")
        tag = ctypes.create_string_buffer(16)
        if L.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1:
            raise CryptoError("AEAD GET_TAG failed")
        return ct_buf.raw[:ct_written] + fin_buf.raw[: out_len.value] + tag.raw
    finally:
        L.EVP_CIPHER_CTX_free(ctx)


def _evp_aead_decrypt(cipher_ptr: int, key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    if len(ct_and_tag) < 16:
        raise AuthenticationFailedError("Truncated AEAD ciphertext")
    ct = ct_and_tag[:-16]
    tag = ct_and_tag[-16:]
    L = _OSSL.lib
    ctx = L.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoError("EVP_CIPHER_CTX_new failed")
    try:
        if L.EVP_DecryptInit_ex(ctx, cipher_ptr, None, None, None) != 1:
            raise CryptoError("EVP_DecryptInit_ex failed")
        if L.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) != 1:
            raise CryptoError("EVP_CTRL_AEAD_SET_IVLEN failed")
        if L.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise CryptoError("EVP_DecryptInit_ex key/nonce failed")

        out_len = ctypes.c_int(0)
        if aad:
            if L.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise CryptoError("AEAD AAD decrypt failed")

        pt_buf = ctypes.create_string_buffer(len(ct) + 16)
        pt_written = 0
        if ct:
            if L.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(out_len), ct, len(ct)) != 1:
                raise CryptoError("AEAD DecryptUpdate failed")
            pt_written = out_len.value

        tag_buf = ctypes.create_string_buffer(tag, 16)
        if L.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_AEAD_SET_TAG, 16, tag_buf) != 1:
            raise CryptoError("AEAD SET_TAG failed")
        fin_buf = ctypes.create_string_buffer(16)
        if L.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len)) != 1:
            raise AuthenticationFailedError("AEAD authentication tag verification failed")
        return pt_buf.raw[:pt_written] + fin_buf.raw[: out_len.value]
    finally:
        L.EVP_CIPHER_CTX_free(ctx)


def aead_encrypt(algo: CipherAlgorithm, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise CryptoError("AEAD requires a 32-byte key")
    if len(nonce) != algo.nonce_len:
        raise CryptoError(f"Expected {algo.nonce_len}-byte nonce for {algo.slug}")
    if algo == CipherAlgorithm.AES_256_GCM:
        return _evp_aead_encrypt(_OSSL.lib.EVP_aes_256_gcm(), key, nonce, plaintext, aad)
    if algo == CipherAlgorithm.CHACHA20_POLY1305:
        return _evp_aead_encrypt(_OSSL.lib.EVP_chacha20_poly1305(), key, nonce, plaintext, aad)
    subkey = hchacha20(key, nonce[:16])
    subnonce = b"\x00\x00\x00\x00" + nonce[16:24]
    return _evp_aead_encrypt(_OSSL.lib.EVP_chacha20_poly1305(), subkey, subnonce, plaintext, aad)


def aead_decrypt(algo: CipherAlgorithm, key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise CryptoError("AEAD requires a 32-byte key")
    if len(nonce) != algo.nonce_len:
        raise AuthenticationFailedError(f"Invalid nonce length {len(nonce)}")
    if algo == CipherAlgorithm.AES_256_GCM:
        return _evp_aead_decrypt(_OSSL.lib.EVP_aes_256_gcm(), key, nonce, ct_and_tag, aad)
    if algo == CipherAlgorithm.CHACHA20_POLY1305:
        return _evp_aead_decrypt(_OSSL.lib.EVP_chacha20_poly1305(), key, nonce, ct_and_tag, aad)
    subkey = hchacha20(key, nonce[:16])
    subnonce = b"\x00\x00\x00\x00" + nonce[16:24]
    return _evp_aead_decrypt(_OSSL.lib.EVP_chacha20_poly1305(), subkey, subnonce, ct_and_tag, aad)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def argon2id_derive(password: bytes, salt: bytes, memcost_kib: int = 19456, iterations: int = 2, lanes: int = 1, length: int = 32) -> bytes:
    """Derive key via OpenSSL 3.5 ARGON2ID."""
    L = _OSSL.lib
    kdf = L.EVP_KDF_fetch(None, b"ARGON2ID", None)
    if not kdf:
        raise CryptoError("OpenSSL ARGON2ID provider unavailable")
    ctx = L.EVP_KDF_CTX_new(kdf)
    try:
        pw_buf = ctypes.create_string_buffer(password, max(len(password), 1))
        salt_buf = ctypes.create_string_buffer(salt, max(len(salt), 1))
        th = ctypes.c_uint32(lanes)
        ln = ctypes.c_uint32(lanes)
        mc = ctypes.c_uint32(memcost_kib)
        it = ctypes.c_uint32(iterations)
        params = (_OSSLParam * 7)(
            _OSSLParam(b"pass", _OSSL_PARAM_OCTET, ctypes.cast(pw_buf, ctypes.c_void_p), len(password), 0),
            _OSSLParam(b"salt", _OSSL_PARAM_OCTET, ctypes.cast(salt_buf, ctypes.c_void_p), len(salt), 0),
            _OSSLParam(b"threads", _OSSL_PARAM_UINT, ctypes.cast(ctypes.pointer(th), ctypes.c_void_p), 4, 0),
            _OSSLParam(b"lanes", _OSSL_PARAM_UINT, ctypes.cast(ctypes.pointer(ln), ctypes.c_void_p), 4, 0),
            _OSSLParam(b"memcost", _OSSL_PARAM_UINT, ctypes.cast(ctypes.pointer(mc), ctypes.c_void_p), 4, 0),
            _OSSLParam(b"iter", _OSSL_PARAM_UINT, ctypes.cast(ctypes.pointer(it), ctypes.c_void_p), 4, 0),
            _OSSLParam(None, 0, None, 0, 0),
        )
        out = ctypes.create_string_buffer(length)
        if L.EVP_KDF_derive(ctx, out, length, params) != 1:
            raise CryptoError("Argon2id derivation failed")
        return out.raw
    finally:
        L.EVP_KDF_CTX_free(ctx)
        L.EVP_KDF_free(kdf)


def derive_chunk_key(dek: bytes, key_version: int, file_id: int, chunk_index: int, algo: CipherAlgorithm) -> bytes:
    salt = struct.pack(">II", file_id, chunk_index)
    info = b"CTGRAPH-CHUNK-KEY-V1\x00" + struct.pack(">IB", key_version, int(algo))
    return hkdf_sha256(dek, salt, info, 32)


def derive_metadata_key(dek: bytes, container_id_bytes: bytes, key_version: int) -> bytes:
    info = b"CTGRAPH-META-KEY-V1\x00" + struct.pack(">I", key_version)
    return hkdf_sha256(dek, container_id_bytes, info, 32)


def _extract_raw_pub_priv(name: bytes) -> Tuple[bytes, bytes]:
    L = _OSSL.lib
    pkey = L.EVP_PKEY_Q_keygen(None, None, name)
    if not pkey:
        raise CryptoError(f"Keygen failed for {name!r}")
    try:
        pub = ctypes.create_string_buffer(64)
        plen = ctypes.c_size_t(len(pub))
        priv = ctypes.create_string_buffer(64)
        slen = ctypes.c_size_t(len(priv))
        if L.EVP_PKEY_get_raw_public_key(pkey, pub, ctypes.byref(plen)) != 1:
            raise CryptoError(f"get_raw_public_key failed for {name!r}")
        if L.EVP_PKEY_get_raw_private_key(pkey, priv, ctypes.byref(slen)) != 1:
            raise CryptoError(f"get_raw_private_key failed for {name!r}")
        return pub.raw[: plen.value], priv.raw[: slen.value]
    finally:
        L.EVP_PKEY_free(pkey)


def _mlkem768_keygen() -> Tuple[bytes, bytes]:
    L = _OSSL.lib
    pkey = L.EVP_PKEY_Q_keygen(None, None, b"ML-KEM-768")
    if not pkey:
        raise CryptoError("ML-KEM-768 keygen failed")
    try:
        pub = ctypes.create_string_buffer(1184)
        plen = ctypes.c_size_t(0)
        priv = ctypes.create_string_buffer(2400)
        slen = ctypes.c_size_t(0)
        if L.EVP_PKEY_get_octet_string_param(pkey, b"pub", pub, 1184, ctypes.byref(plen)) != 1:
            raise CryptoError("ML-KEM-768 pub extraction failed")
        if L.EVP_PKEY_get_octet_string_param(pkey, b"priv", priv, 2400, ctypes.byref(slen)) != 1:
            raise CryptoError("ML-KEM-768 priv extraction failed")
        return pub.raw[: plen.value], priv.raw[: slen.value]
    finally:
        L.EVP_PKEY_free(pkey)


def _mlkem768_encaps(pub_bytes: bytes) -> Tuple[bytes, bytes]:
    L = _OSSL.lib
    ctx = L.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-768", None)
    if not ctx or L.EVP_PKEY_fromdata_init(ctx) != 1:
        raise CryptoError("ML-KEM-768 fromdata_init failed")
    pbuf = ctypes.create_string_buffer(pub_bytes, len(pub_bytes))
    params = (_OSSLParam * 2)(
        _OSSLParam(b"pub", _OSSL_PARAM_OCTET, ctypes.cast(pbuf, ctypes.c_void_p), len(pub_bytes), 0),
        _OSSLParam(None, 0, None, 0, 0),
    )
    pkey = ctypes.c_void_p()
    try:
        if L.EVP_PKEY_fromdata(ctx, ctypes.byref(pkey), _EVP_PKEY_PUBLIC_KEY, params) != 1:
            raise CryptoError("ML-KEM-768 public key load failed")
        ectx = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        try:
            if L.EVP_PKEY_encapsulate_init(ectx, None) != 1:
                raise CryptoError("ML-KEM-768 encapsulate_init failed")
            ct = ctypes.create_string_buffer(1088)
            ss = ctypes.create_string_buffer(32)
            ct_len = ctypes.c_size_t(1088)
            ss_len = ctypes.c_size_t(32)
            if L.EVP_PKEY_encapsulate(ectx, ct, ctypes.byref(ct_len), ss, ctypes.byref(ss_len)) != 1:
                raise CryptoError("ML-KEM-768 encapsulate failed")
            return ct.raw[: ct_len.value], ss.raw[: ss_len.value]
        finally:
            L.EVP_PKEY_CTX_free(ectx)
    finally:
        if pkey:
            L.EVP_PKEY_free(pkey)
        L.EVP_PKEY_CTX_free(ctx)


def _mlkem768_decaps(priv_bytes: bytes, ct_bytes: bytes) -> bytes:
    L = _OSSL.lib
    ctx = L.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-768", None)
    if not ctx or L.EVP_PKEY_fromdata_init(ctx) != 1:
        raise CryptoError("ML-KEM-768 decaps fromdata_init failed")
    sbuf = ctypes.create_string_buffer(priv_bytes, len(priv_bytes))
    params = (_OSSLParam * 2)(
        _OSSLParam(b"priv", _OSSL_PARAM_OCTET, ctypes.cast(sbuf, ctypes.c_void_p), len(priv_bytes), 0),
        _OSSLParam(None, 0, None, 0, 0),
    )
    pkey = ctypes.c_void_p()
    try:
        if L.EVP_PKEY_fromdata(ctx, ctypes.byref(pkey), _EVP_PKEY_KEYPAIR, params) != 1:
            raise CryptoError("ML-KEM-768 private key load failed")
        dctx = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        try:
            if L.EVP_PKEY_decapsulate_init(dctx, None) != 1:
                raise CryptoError("ML-KEM-768 decapsulate_init failed")
            ss = ctypes.create_string_buffer(32)
            ss_len = ctypes.c_size_t(32)
            if L.EVP_PKEY_decapsulate(dctx, ss, ctypes.byref(ss_len), ct_bytes, len(ct_bytes)) != 1:
                raise CryptoError("ML-KEM-768 decapsulate failed")
            return ss.raw[: ss_len.value]
        finally:
            L.EVP_PKEY_CTX_free(dctx)
    finally:
        if pkey:
            L.EVP_PKEY_free(pkey)
        L.EVP_PKEY_CTX_free(ctx)


def _x25519_derive(priv_bytes: bytes, peer_pub_bytes: bytes) -> bytes:
    L = _OSSL.lib
    sk = L.EVP_PKEY_new_raw_private_key_ex(None, b"X25519", None, priv_bytes, len(priv_bytes))
    pk = L.EVP_PKEY_new_raw_public_key_ex(None, b"X25519", None, peer_pub_bytes, len(peer_pub_bytes))
    if not sk or not pk:
        if sk: L.EVP_PKEY_free(sk)
        if pk: L.EVP_PKEY_free(pk)
        raise CryptoError("Invalid X25519 key material")
    ctx = L.EVP_PKEY_CTX_new_from_pkey(None, sk, None)
    try:
        if L.EVP_PKEY_derive_init(ctx) != 1 or L.EVP_PKEY_derive_set_peer(ctx, pk) != 1:
            raise CryptoError("X25519 derive init failed")
        out = ctypes.create_string_buffer(32)
        olen = ctypes.c_size_t(32)
        if L.EVP_PKEY_derive(ctx, out, ctypes.byref(olen)) != 1:
            raise CryptoError("X25519 derive failed")
        return out.raw[: olen.value]
    finally:
        L.EVP_PKEY_CTX_free(ctx)
        L.EVP_PKEY_free(sk)
        L.EVP_PKEY_free(pk)


def _ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    L = _OSSL.lib
    sk = L.EVP_PKEY_new_raw_private_key_ex(None, b"ED25519", None, seed, len(seed))
    if not sk:
        raise CryptoError("Invalid Ed25519 seed")
    mctx = L.EVP_MD_CTX_new()
    try:
        if L.EVP_DigestSignInit_ex(mctx, None, None, None, None, sk, None) != 1:
            raise CryptoError("Ed25519 sign init failed")
        sig = ctypes.create_string_buffer(64)
        slen = ctypes.c_size_t(64)
        if L.EVP_DigestSign(mctx, sig, ctypes.byref(slen), msg, len(msg)) != 1:
            raise CryptoError("Ed25519 sign failed")
        return sig.raw[: slen.value]
    finally:
        L.EVP_MD_CTX_free(mctx)
        L.EVP_PKEY_free(sk)


def _ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> None:
    L = _OSSL.lib
    pk = L.EVP_PKEY_new_raw_public_key_ex(None, b"ED25519", None, pub, len(pub))
    if not pk:
        raise SignatureInvalidError("Invalid Ed25519 public key")
    mctx = L.EVP_MD_CTX_new()
    try:
        if L.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pk, None) != 1:
            raise SignatureInvalidError("Ed25519 verify init failed")
        if L.EVP_DigestVerify(mctx, sig, len(sig), msg, len(msg)) != 1:
            raise SignatureInvalidError("Ed25519 manifest signature invalid")
    finally:
        L.EVP_MD_CTX_free(mctx)
        L.EVP_PKEY_free(pk)


def _bio_read_all(bio: int) -> bytes:
    buf = ctypes.create_string_buffer(16384)
    out = bytearray()
    while True:
        n = _OSSL.lib.BIO_read(bio, buf, len(buf))
        if n <= 0:
            break
        out.extend(buf.raw[:n])
    return bytes(out)


def _rsa4096_keygen() -> Tuple[str, str]:
    L = _OSSL.lib
    pkey = L.EVP_PKEY_Q_keygen(None, None, b"RSA", ctypes.c_size_t(4096))
    if not pkey:
        raise CryptoError("RSA-4096 generation failed")
    try:
        pub_bio = L.BIO_new(L.BIO_s_mem())
        priv_bio = L.BIO_new(L.BIO_s_mem())
        try:
            L.PEM_write_bio_PUBKEY(pub_bio, pkey)
            L.PEM_write_bio_PrivateKey(priv_bio, pkey, None, None, 0, None, None)
            return _bio_read_all(pub_bio).decode("ascii"), _bio_read_all(priv_bio).decode("ascii")
        finally:
            L.BIO_free(pub_bio)
            L.BIO_free(priv_bio)
    finally:
        L.EVP_PKEY_free(pkey)


def _rsa_oaep_encrypt(pub_pem: str, pt: bytes) -> bytes:
    L = _OSSL.lib
    pem_bytes = pub_pem.encode("ascii")
    bio = L.BIO_new_mem_buf(pem_bytes, len(pem_bytes))
    pkey = L.PEM_read_bio_PUBKEY(bio, None, None, None)
    L.BIO_free(bio)
    if not pkey:
        raise CryptoError("Invalid RSA public key PEM")
    ctx = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    try:
        if L.EVP_PKEY_encrypt_init(ctx) != 1:
            raise CryptoError("RSA encrypt_init failed")
        L.EVP_PKEY_CTX_ctrl(ctx, 6, -1, _EVP_PKEY_CTRL_RSA_PADDING, _RSA_PKCS1_OAEP_PADDING, None)
        L.EVP_PKEY_CTX_ctrl(ctx, 6, -1, _EVP_PKEY_CTRL_RSA_OAEP_MD, 0, L.EVP_sha256())
        out = ctypes.create_string_buffer(512)
        olen = ctypes.c_size_t(512)
        if L.EVP_PKEY_encrypt(ctx, out, ctypes.byref(olen), pt, len(pt)) != 1:
            raise CryptoError("RSA OAEP encrypt failed")
        return out.raw[: olen.value]
    finally:
        L.EVP_PKEY_CTX_free(ctx)
        L.EVP_PKEY_free(pkey)


def _rsa_oaep_decrypt(priv_pem: str, ct: bytes) -> bytes:
    L = _OSSL.lib
    pem_bytes = priv_pem.encode("ascii")
    bio = L.BIO_new_mem_buf(pem_bytes, len(pem_bytes))
    pkey = L.PEM_read_bio_PrivateKey(bio, None, None, None)
    L.BIO_free(bio)
    if not pkey:
        raise AccessDeniedError("Invalid RSA private key PEM")
    ctx = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    try:
        if L.EVP_PKEY_decrypt_init(ctx) != 1:
            raise CryptoError("RSA decrypt_init failed")
        L.EVP_PKEY_CTX_ctrl(ctx, 6, -1, _EVP_PKEY_CTRL_RSA_PADDING, _RSA_PKCS1_OAEP_PADDING, None)
        L.EVP_PKEY_CTX_ctrl(ctx, 6, -1, _EVP_PKEY_CTRL_RSA_OAEP_MD, 0, L.EVP_sha256())
        out = ctypes.create_string_buffer(512)
        olen = ctypes.c_size_t(512)
        if L.EVP_PKEY_decrypt(ctx, out, ctypes.byref(olen), ct, len(ct)) != 1:
            raise AccessDeniedError("RSA OAEP decrypt failed")
        return out.raw[: olen.value]
    finally:
        L.EVP_PKEY_CTX_free(ctx)
        L.EVP_PKEY_free(pkey)


@dataclass
class PublicKeyBundle:
    format_version: int
    key_id: str
    fingerprint: str
    created_at: str
    ed25519_pub_b64: str
    x25519_pub_b64: str
    mlkem768_pub_b64: str
    rsa4096_spki_pem: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "format_version": self.format_version,
            "key_id": self.key_id,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at,
            "ed25519_pub_b64": self.ed25519_pub_b64,
            "x25519_pub_b64": self.x25519_pub_b64,
            "mlkem768_pub_b64": self.mlkem768_pub_b64,
            "rsa4096_spki_pem": self.rsa4096_spki_pem,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "PublicKeyBundle":
        return cls(
            format_version=int(d["format_version"]),
            key_id=d["key_id"],
            fingerprint=d["fingerprint"],
            created_at=d["created_at"],
            ed25519_pub_b64=d["ed25519_pub_b64"],
            x25519_pub_b64=d["x25519_pub_b64"],
            mlkem768_pub_b64=d["mlkem768_pub_b64"],
            rsa4096_spki_pem=d.get("rsa4096_spki_pem"),
        )


@dataclass
class PrivateKeyBundle:
    format_version: int
    key_id: str
    fingerprint: str
    ed25519_seed_b64: str
    x25519_secret_b64: str
    mlkem768_dk_b64: str
    rsa4096_pkcs8_pem: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "format_version": self.format_version,
            "key_id": self.key_id,
            "fingerprint": self.fingerprint,
            "ed25519_seed_b64": self.ed25519_seed_b64,
            "x25519_secret_b64": self.x25519_secret_b64,
            "mlkem768_dk_b64": self.mlkem768_dk_b64,
            "rsa4096_pkcs8_pem": self.rsa4096_pkcs8_pem,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "PrivateKeyBundle":
        return cls(
            format_version=int(d["format_version"]),
            key_id=d["key_id"],
            fingerprint=d["fingerprint"],
            ed25519_seed_b64=d["ed25519_seed_b64"],
            x25519_secret_b64=d["x25519_secret_b64"],
            mlkem768_dk_b64=d["mlkem768_dk_b64"],
            rsa4096_pkcs8_pem=d.get("rsa4096_pkcs8_pem"),
        )


def generate_identity_keypair(key_id: str = "default", include_rsa4096: bool = False) -> Tuple[PublicKeyBundle, PrivateKeyBundle]:
    ed_pub, ed_seed = _extract_raw_pub_priv(b"ED25519")
    x_pub, x_priv = _extract_raw_pub_priv(b"X25519")
    ml_pub, ml_priv = _mlkem768_keygen()
    rsa_pub, rsa_priv = _rsa4096_keygen() if include_rsa4096 else (None, None)

    fp = hashlib.sha256(b"CTGRAPH-PUBKEY-FP-V1\x00" + ed_pub + x_pub + ml_pub).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    pub = PublicKeyBundle(
        format_version=1,
        key_id=key_id,
        fingerprint=fp,
        created_at=now_iso,
        ed25519_pub_b64=base64.b64encode(ed_pub).decode("ascii"),
        x25519_pub_b64=base64.b64encode(x_pub).decode("ascii"),
        mlkem768_pub_b64=base64.b64encode(ml_pub).decode("ascii"),
        rsa4096_spki_pem=rsa_pub,
    )
    priv = PrivateKeyBundle(
        format_version=1,
        key_id=key_id,
        fingerprint=fp,
        ed25519_seed_b64=base64.b64encode(ed_seed).decode("ascii"),
        x25519_secret_b64=base64.b64encode(x_priv).decode("ascii"),
        mlkem768_dk_b64=base64.b64encode(ml_priv).decode("ascii"),
        rsa4096_pkcs8_pem=rsa_priv,
    )
    return pub, priv


def protect_private_key_bundle(private: PrivateKeyBundle, passphrase: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek = argon2id_derive(passphrase.encode("utf-8"), salt)
    pt = json.dumps(private.to_dict(), sort_keys=True).encode("utf-8")
    ct = aead_encrypt(CipherAlgorithm.AES_256_GCM, kek, nonce, pt, b"CTGRAPH-PRIVKEY-STORE-V1")
    return json.dumps(
        {
            "format": "ctgraph-encrypted-private-key-v1",
            "kdf": "argon2id",
            "cipher": "aes-256-gcm",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")


def unlock_private_key_bundle(protected_json: bytes, passphrase: str) -> PrivateKeyBundle:
    doc = json.loads(protected_json.decode("utf-8"))
    salt = base64.b64decode(doc["salt_b64"])
    nonce = base64.b64decode(doc["nonce_b64"])
    ct = base64.b64decode(doc["ciphertext_b64"])
    kek = argon2id_derive(passphrase.encode("utf-8"), salt)
    pt = aead_decrypt(CipherAlgorithm.AES_256_GCM, kek, nonce, ct, b"CTGRAPH-PRIVKEY-STORE-V1")
    return PrivateKeyBundle.from_dict(json.loads(pt.decode("utf-8")))


def _build_hybrid_kek(
    ss_x: bytes,
    ss_ml: bytes,
    eph_pub: bytes,
    recip_x_pub: bytes,
    salt: bytes,
    container_id_bytes: bytes,
    key_version: int,
    recipient_fp: str,
) -> bytes:
    ikm = ss_x + ss_ml + eph_pub + recip_x_pub
    info = (
        b"CTGRAPH-HYBRID-KEM-V1\x00"
        + container_id_bytes
        + struct.pack(">I", key_version)
        + recipient_fp.encode("utf-8")
    )
    return hkdf_sha256(ikm, salt, info, 32)


def _envelope_aad(container_id_bytes: bytes, key_version: int, recipient_fp: str) -> bytes:
    return (
        b"CTGRAPH-DEK-WRAP-V1\x00"
        + container_id_bytes
        + struct.pack(">I", key_version)
        + recipient_fp.encode("utf-8")
    )


def wrap_dek_for_recipient(
    dek: bytes,
    recipient: PublicKeyBundle,
    container_id_bytes: bytes,
    key_version: int,
    previous_key_version: Optional[int] = None,
    rotation_reason: str = "initial",
    kem_mode: str = "hybrid-x25519-mlkem768",
    user_code_policy_id: Optional[str] = None,
) -> dict:
    salt = os.urandom(32)
    nonce = os.urandom(12)
    aad = _envelope_aad(container_id_bytes, key_version, recipient.fingerprint)
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    if kem_mode == "hybrid-x25519-mlkem768":
        recip_x_pub = base64.b64decode(recipient.x25519_pub_b64)
        eph_pub, eph_priv = _extract_raw_pub_priv(b"X25519")
        ss_x = _x25519_derive(eph_priv, recip_x_pub)

        recip_ml_pub = base64.b64decode(recipient.mlkem768_pub_b64)
        ct_ml, ss_ml = _mlkem768_encaps(recip_ml_pub)

        kek = _build_hybrid_kek(
            ss_x, ss_ml, eph_pub, recip_x_pub, salt, container_id_bytes, key_version, recipient.fingerprint
        )
        wrapped = aead_encrypt(CipherAlgorithm.AES_256_GCM, kek, nonce, dek, aad)
        return {
            "key_version": key_version,
            "status": "active",
            "kem_mode": kem_mode,
            "algo_id": int(CipherAlgorithm.AES_256_GCM),
            "created_at": now_iso,
            "previous_key_version": previous_key_version,
            "rotation_reason": rotation_reason,
            "recipient_fingerprint": recipient.fingerprint,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "x25519_ephemeral_pub_b64": base64.b64encode(eph_pub).decode("ascii"),
            "mlkem768_ciphertext_b64": base64.b64encode(ct_ml).decode("ascii"),
            "rsa4096_wrapped_kek_b64": None,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
            "user_code_required": user_code_policy_id is not None,
            "user_code_policy_id": user_code_policy_id,
        }
    elif kem_mode == "rsa-4096-legacy":
        if not recipient.rsa4096_spki_pem:
            raise CryptoError("Recipient has no RSA-4096 public key")
        kek = os.urandom(32)
        wrapped_kek = _rsa_oaep_encrypt(recipient.rsa4096_spki_pem, kek)
        wrapped = aead_encrypt(CipherAlgorithm.AES_256_GCM, kek, nonce, dek, aad)
        return {
            "key_version": key_version,
            "status": "active",
            "kem_mode": kem_mode,
            "algo_id": int(CipherAlgorithm.AES_256_GCM),
            "created_at": now_iso,
            "previous_key_version": previous_key_version,
            "rotation_reason": rotation_reason,
            "recipient_fingerprint": recipient.fingerprint,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "x25519_ephemeral_pub_b64": None,
            "mlkem768_ciphertext_b64": None,
            "rsa4096_wrapped_kek_b64": base64.b64encode(wrapped_kek).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
            "user_code_required": user_code_policy_id is not None,
            "user_code_policy_id": user_code_policy_id,
        }
    raise MalformedContainerError(f"Unsupported KEM mode: {kem_mode}")


def unwrap_dek_with_private_key(
    envelope: dict,
    private: PrivateKeyBundle,
    container_id_bytes: bytes,
) -> bytes:
    if not hmac.compare_digest(envelope["recipient_fingerprint"], private.fingerprint):
        raise AccessDeniedError("Private key fingerprint does not match envelope recipient")
    if envelope.get("status") == "revoked":
        raise KeyUnavailableError(f"Key version {envelope['key_version']} is revoked")

    key_version = int(envelope["key_version"])
    salt = base64.b64decode(envelope["salt_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    wrapped_dek = base64.b64decode(envelope["wrapped_dek_b64"])
    aad = _envelope_aad(container_id_bytes, key_version, envelope["recipient_fingerprint"])
    kem_mode = envelope["kem_mode"]

    if kem_mode == "hybrid-x25519-mlkem768":
        x_sk = base64.b64decode(private.x25519_secret_b64)
        # Derive public key from X25519 secret via OpenSSL
        L = _OSSL.lib
        sk_pkey = L.EVP_PKEY_new_raw_private_key_ex(None, b"X25519", None, x_sk, len(x_sk))
        if not sk_pkey:
            raise CryptoError("Invalid X25519 private key")
        try:
            pub_buf = ctypes.create_string_buffer(32)
            plen = ctypes.c_size_t(32)
            L.EVP_PKEY_get_raw_public_key(sk_pkey, pub_buf, ctypes.byref(plen))
            recip_x_pub = pub_buf.raw[: plen.value]
        finally:
            L.EVP_PKEY_free(sk_pkey)

        eph_pub = base64.b64decode(envelope["x25519_ephemeral_pub_b64"])
        ss_x = _x25519_derive(x_sk, eph_pub)
        ml_dk = base64.b64decode(private.mlkem768_dk_b64)
        ct_ml = base64.b64decode(envelope["mlkem768_ciphertext_b64"])
        ss_ml = _mlkem768_decaps(ml_dk, ct_ml)
        kek = _build_hybrid_kek(
            ss_x, ss_ml, eph_pub, recip_x_pub, salt, container_id_bytes, key_version, envelope["recipient_fingerprint"]
        )
    elif kem_mode == "rsa-4096-legacy":
        if not private.rsa4096_pkcs8_pem:
            raise AccessDeniedError("Private key bundle lacks RSA-4096 key")
        wrapped_kek = base64.b64decode(envelope["rsa4096_wrapped_kek_b64"])
        kek = _rsa_oaep_decrypt(private.rsa4096_pkcs8_pem, wrapped_kek)
    else:
        raise MalformedContainerError(f"Unsupported KEM mode: {kem_mode}")

    return aead_decrypt(CipherAlgorithm.AES_256_GCM, kek, nonce, wrapped_dek, aad)


def _manifest_signing_message(manifest_canonical_bytes: bytes, integrity_root_hex: str) -> bytes:
    return (
        b"CTGRAPH-MANIFEST-V1\x00"
        + hashlib.sha256(manifest_canonical_bytes).digest()
        + integrity_root_hex.encode("ascii")
    )


def sign_manifest(private: PrivateKeyBundle, manifest_bytes: bytes, integrity_root_hex: str) -> bytes:
    seed = base64.b64decode(private.ed25519_seed_b64)
    msg = _manifest_signing_message(manifest_bytes, integrity_root_hex)
    return _ed25519_sign(seed, msg)


def verify_manifest_signature(
    public: PublicKeyBundle, manifest_bytes: bytes, integrity_root_hex: str, signature_bytes: bytes
) -> None:
    pub = base64.b64decode(public.ed25519_pub_b64)
    msg = _manifest_signing_message(manifest_bytes, integrity_root_hex)
    _ed25519_verify(pub, msg, signature_bytes)


@dataclass
class UserCodePolicy:
    policy_id: str
    account_id: str
    operation_scope: str
    salt_b64: str
    verifier_b64: str
    expires_at: str
    max_attempts: int
    failed_attempts: int = 0
    locked_until: Optional[str] = None

    @classmethod
    def create(
        cls,
        policy_id: str,
        account_id: str,
        operation_scope: str,
        code: str,
        ttl_seconds: int = 300,
        max_attempts: int = 5,
    ) -> "UserCodePolicy":
        salt = os.urandom(16)
        bound = f"{account_id}:{operation_scope}:{code}".encode("utf-8")
        verifier = argon2id_derive(bound, salt)
        exp = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat().replace("+00:00", "Z")
        return cls(
            policy_id=policy_id,
            account_id=account_id,
            operation_scope=operation_scope,
            salt_b64=base64.b64encode(salt).decode("ascii"),
            verifier_b64=base64.b64encode(verifier).decode("ascii"),
            expires_at=exp,
            max_attempts=max(1, max_attempts),
        )

    def verify(self, account_id: str, operation_scope: str, candidate_code: str) -> None:
        now = datetime.now(timezone.utc)
        if self.locked_until:
            until = datetime.fromisoformat(self.locked_until.replace("Z", "+00:00"))
            if now < until:
                raise RateLimitedError(max(1, int((until - now).total_seconds())))
        exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        if now > exp:
            raise UserCodeRejectedError("User authorization code expired")
        if self.account_id != account_id or self.operation_scope != operation_scope:
            raise UserCodeRejectedError("User authorization code not bound to account/operation")

        salt = base64.b64decode(self.salt_b64)
        expected = base64.b64decode(self.verifier_b64)
        bound = f"{account_id}:{operation_scope}:{candidate_code}".encode("utf-8")
        actual = argon2id_derive(bound, salt)
        if hmac.compare_digest(actual, expected):
            self.failed_attempts = 0
            self.locked_until = None
            return

        self.failed_attempts += 1
        if self.failed_attempts >= self.max_attempts:
            exp_pow = min(self.failed_attempts - self.max_attempts, 6)
            lock_secs = 30 * (1 << exp_pow)
            self.locked_until = (now + timedelta(seconds=lock_secs)).isoformat().replace("+00:00", "Z")
        raise UserCodeRejectedError("Invalid user authorization code")
