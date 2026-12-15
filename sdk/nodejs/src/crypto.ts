import crypto from "node:crypto";

export enum CipherAlgorithm {
  Aes256Gcm = 1,
  ChaCha20Poly1305 = 2,
  XChaCha20Poly1305 = 3,
}

export const CTGRAPH_MIMETYPE = "application/vnd.timeswap.ctgraph+zip";
export const CTGRAPH_FORMAT_VERSION = "1.0";

export interface PublicKeyBundle {
  format_version: number;
  key_id: string;
  fingerprint: string;
  created_at: string;
  ed25519_pub_b64: string;
  x25519_pub_b64: string;
  mlkem768_pub_b64: string;
  rsa4096_spki_pem?: string | null;
}

export interface Manifest {
  format_version: string;
  container_id: string;
  created_at: string;
  updated_at: string;
  active_key_version: number;
  cipher: string;
  cipher_id: number;
  kem_mode: string;
  chunk_size: number;
  erasure_coding: { data_shards: number; parity_shards: number };
  recipient_fingerprint: string;
  signing_key_fingerprint?: string | null;
  integrity_root_sha256: string;
}

/**
 * RFC 5869 HKDF-SHA256 matching Rust `ctgraph-core` and Python `openssl_backend`.
 */
export function hkdfSha256(ikm: Buffer, salt: Buffer, info: Buffer, length = 32): Buffer {
  const actualSalt = salt.length > 0 ? salt : Buffer.alloc(32, 0);
  return Buffer.from(crypto.hkdfSync("sha256", ikm, actualSalt, info, length));
}

export function deriveChunkKey(
  dek: Buffer,
  keyVersion: number,
  fileId: number,
  chunkIndex: number,
  algo: CipherAlgorithm
): Buffer {
  const salt = Buffer.alloc(8);
  salt.writeUInt32BE(fileId, 0);
  salt.writeUInt32BE(chunkIndex, 4);
  const info = Buffer.concat([
    Buffer.from("CTGRAPH-CHUNK-KEY-V1\x00", "ascii"),
    Buffer.from([
      (keyVersion >>> 24) & 0xff,
      (keyVersion >>> 16) & 0xff,
      (keyVersion >>> 8) & 0xff,
      keyVersion & 0xff,
      algo,
    ]),
  ]);
  return hkdfSha256(dek, salt, info, 32);
}

export function deriveMetadataKey(dek: Buffer, containerIdBytes: Buffer, keyVersion: number): Buffer {
  const ver = Buffer.alloc(4);
  ver.writeUInt32BE(keyVersion, 0);
  const info = Buffer.concat([Buffer.from("CTGRAPH-META-KEY-V1\x00", "ascii"), ver]);
  return hkdfSha256(dek, containerIdBytes, info, 32);
}

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(x: Uint32Array, a: number, b: number, c: number, d: number): void {
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
  x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
  x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
}

export function hchacha20(key: Buffer, nonce16: Buffer): Buffer {
  const init = Buffer.concat([Buffer.from("expand 32-byte k", "ascii"), key, nonce16]);
  const state = new Uint32Array(16);
  for (let i = 0; i < 16; i++) state[i] = init.readUInt32LE(i * 4);
  for (let i = 0; i < 10; i++) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  const picks = [0, 1, 2, 3, 12, 13, 14, 15];
  picks.forEach((idx, i) => out.writeUInt32LE(state[idx], i * 4));
  return out;
}

export function aeadEncrypt(
  algo: CipherAlgorithm,
  key: Buffer,
  nonce: Buffer,
  plaintext: Buffer,
  aad: Buffer
): Buffer {
  let actualKey = key;
  let actualNonce = nonce;
  let nodeAlgo: "aes-256-gcm" | "chacha20-poly1305" =
    algo === CipherAlgorithm.Aes256Gcm ? "aes-256-gcm" : "chacha20-poly1305";

  if (algo === CipherAlgorithm.XChaCha20Poly1305) {
    actualKey = hchacha20(key, nonce.subarray(0, 16));
    actualNonce = Buffer.concat([Buffer.alloc(4, 0), nonce.subarray(16, 24)]);
  }
  const cipher = crypto.createCipheriv(nodeAlgo, actualKey, actualNonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}

export function aeadDecrypt(
  algo: CipherAlgorithm,
  key: Buffer,
  nonce: Buffer,
  ctAndTag: Buffer,
  aad: Buffer
): Buffer {
  if (ctAndTag.length < 16) throw new Error("Truncated AEAD ciphertext");
  let actualKey = key;
  let actualNonce = nonce;
  let nodeAlgo: "aes-256-gcm" | "chacha20-poly1305" =
    algo === CipherAlgorithm.Aes256Gcm ? "aes-256-gcm" : "chacha20-poly1305";

  if (algo === CipherAlgorithm.XChaCha20Poly1305) {
    actualKey = hchacha20(key, nonce.subarray(0, 16));
    actualNonce = Buffer.concat([Buffer.alloc(4, 0), nonce.subarray(16, 24)]);
  }
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const decipher = crypto.createDecipheriv(nodeAlgo, actualKey, actualNonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

export function verifyManifestSignature(
  ed25519PubB64: string,
  manifestBytes: Buffer,
  integrityRootHex: string,
  signatureHex: string
): boolean {
  const pubRaw = Buffer.from(ed25519PubB64, "base64");
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const keyObj = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, pubRaw]),
    format: "der",
    type: "spki",
  });
  const msg = Buffer.concat([
    Buffer.from("CTGRAPH-MANIFEST-V1\x00", "ascii"),
    crypto.createHash("sha256").update(manifestBytes).digest(),
    Buffer.from(integrityRootHex, "ascii"),
  ]);
  return crypto.verify(null, msg, keyObj, Buffer.from(signatureHex, "hex"));
}
