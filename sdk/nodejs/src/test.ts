import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  CipherAlgorithm,
  aeadDecrypt,
  deriveChunkKey,
  deriveMetadataKey,
  inspectContainerBuffer,
  validateArchiveEntryPath,
} from "./index.js";

test("cross-language cryptographic vectors match Python and Rust", async () => {
  const vecPath = path.resolve("../../tests/vectors/ctgraph_vectors.json");
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  const dek = Buffer.from(vec.dek_hex, "hex");
  const chunkKey = deriveChunkKey(dek, 1, 1, 1, CipherAlgorithm.Aes256Gcm);
  assert.equal(chunkKey.toString("hex"), vec.chunk_key_v1_f1_c1_aes_hex);

  const cidBytes = Buffer.from(vec.container_id_uuid.replace(/-/g, ""), "hex");
  assert.equal(deriveMetadataKey(dek, cidBytes, 1).toString("hex"), vec.meta_key_v1_hex);

  const aad = Buffer.from(vec.aad_hex, "hex");
  const n12 = Buffer.from(vec.nonce12_hex, "hex");
  const n24 = Buffer.from(vec.nonce24_hex, "hex");
  assert.equal(aeadDecrypt(CipherAlgorithm.Aes256Gcm, chunkKey, n12, Buffer.from(vec.ct_aes256_gcm_hex, "hex"), aad).toString("hex"), vec.plaintext_hex);
  assert.equal(aeadDecrypt(CipherAlgorithm.ChaCha20Poly1305, chunkKey, n12, Buffer.from(vec.ct_chacha20_poly1305_hex, "hex"), aad).toString("hex"), vec.plaintext_hex);
  assert.equal(aeadDecrypt(CipherAlgorithm.XChaCha20Poly1305, chunkKey, n24, Buffer.from(vec.ct_xchacha20_poly1305_hex, "hex"), aad).toString("hex"), vec.plaintext_hex);

  const sampleBuf = fs.readFileSync(path.resolve("../../tests/vectors/sample_vector.CTgraph"));
  const report = await inspectContainerBuffer(sampleBuf, vec.sample_public_key);
  assert.equal(report.formatValid, true);
  assert.equal(report.integrityValid, true);
  assert.equal(report.signatureStatus, "verified");
});

test("ZIP Slip path validation rejects traversal", () => {
  assert.throws(() => validateArchiveEntryPath("../secret.txt"));
  assert.throws(() => validateArchiveEntryPath("/etc/passwd"));
  validateArchiveEntryPath("encrypted_data/file_0001/chunk_000001.bin");
});
