import crypto from "node:crypto";
import JSZip from "jszip";
import { CTGRAPH_MIMETYPE, Manifest, PublicKeyBundle, verifyManifestSignature } from "./crypto.js";

const ENVELOPE_RE = /^key_envelopes\/envelope_\d{4,}\.bin$/;
const CHUNK_RE = /^encrypted_data\/file_\d{4,}\/chunk_\d{6,}\.bin$/;
const PARITY_RE = /^parity\/parity_\d{6,}\.bin$/;

export function validateArchiveEntryPath(name: string): void {
  if (!name || name.includes("\0") || name.includes("\\") || name.startsWith("/") || name.includes("..") || name.includes(":")) {
    throw new Error(`Unsafe archive path rejected: ${name}`);
  }
  const fixed = new Set([
    "mimetype",
    "manifest.json",
    "metadata.bin",
    "public_key.bin",
    "signatures/manifest.sig",
    "recovery/recovery_manifest.bin",
    "integrity/integrity_tree.bin",
  ]);
  if (!fixed.has(name) && !ENVELOPE_RE.test(name) && !CHUNK_RE.test(name) && !PARITY_RE.test(name)) {
    throw new Error(`Archive entry outside CTgraph schema: ${name}`);
  }
}

export function computeMerkleRoot(entries: Record<string, string>): string {
  const keys = Object.keys(entries).sort();
  let leaves = keys.map((k) =>
    crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from("CTGRAPH-LEAF-V1\x00"), Buffer.from(k), Buffer.from("\x00"), Buffer.from(entries[k])]))
      .digest()
  );
  if (leaves.length === 0) {
    leaves = [crypto.createHash("sha256").update("CTGRAPH-EMPTY-TREE").digest()];
  }
  while (leaves.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < leaves.length; i += 2) {
      const left = leaves[i];
      const right = i + 1 < leaves.length ? leaves[i + 1] : left;
      next.push(crypto.createHash("sha256").update(Buffer.concat([Buffer.from("CTGRAPH-NODE-V1\x00"), left, right])).digest());
    }
    leaves = next;
  }
  return leaves[0].toString("hex");
}

export async function inspectContainerBuffer(
  buffer: Buffer,
  trustedSignerPublic?: PublicKeyBundle
): Promise<{
  formatValid: boolean;
  manifest: Manifest;
  integrityValid: boolean;
  signatureStatus: string;
  missingEntries: string[];
  corruptedEntries: string[];
  accessMode: "public-key-only";
}> {
  const zip = await JSZip.loadAsync(buffer);
  const names = Object.keys(zip.files);
  if (names.length === 0) throw new Error("Empty CTgraph archive");
  for (const name of names) {
    if (!zip.files[name].dir) validateArchiveEntryPath(name);
  }
  const mt = await zip.file("mimetype")?.async("string");
  if (mt !== CTGRAPH_MIMETYPE) throw new Error("Invalid CTgraph mimetype");

  const manifestBuf = await zip.file("manifest.json")?.async("nodebuffer");
  const treeBuf = await zip.file("integrity/integrity_tree.bin")?.async("nodebuffer");
  if (!manifestBuf || !treeBuf) throw new Error("Missing manifest.json or integrity_tree.bin");

  const manifest: Manifest = JSON.parse(manifestBuf.toString("utf8"));
  const tree: { entries: Record<string, string>; merkle_root_sha256: string } = JSON.parse(treeBuf.toString("utf8"));

  const missingEntries: string[] = [];
  const corruptedEntries: string[] = [];
  if (computeMerkleRoot(tree.entries) !== manifest.integrity_root_sha256 || tree.merkle_root_sha256 !== manifest.integrity_root_sha256) {
    corruptedEntries.push("integrity/integrity_tree.bin");
  }
  for (const [path, expected] of Object.entries(tree.entries)) {
    const f = zip.file(path);
    if (!f) {
      missingEntries.push(path);
      continue;
    }
    const content = await f.async("nodebuffer");
    const actual = crypto.createHash("sha256").update(content).digest("hex");
    if (actual !== expected) corruptedEntries.push(path);
  }

  let signatureStatus = "missing";
  const sigFile = zip.file("signatures/manifest.sig");
  if (sigFile) {
    const sigDoc = JSON.parse(await sigFile.async("string"));
    if (sigDoc.algorithm === "unsigned") signatureStatus = "unsigned";
    else if (trustedSignerPublic) {
      const ok = verifyManifestSignature(
        trustedSignerPublic.ed25519_pub_b64,
        manifestBuf,
        manifest.integrity_root_sha256,
        sigDoc.signature_hex
      );
      if (!ok) throw new Error("Ed25519 manifest signature invalid");
      signatureStatus = "verified";
    } else {
      signatureStatus = "signed-unverified-no-trusted-key";
    }
  }

  return {
    formatValid: true,
    manifest,
    integrityValid: missingEntries.length === 0 && corruptedEntries.length === 0,
    signatureStatus,
    missingEntries,
    corruptedEntries,
    accessMode: "public-key-only",
  };
}
