import crypto from "node:crypto";
import JSZip from "jszip";
import { computeMerkleRoot, validateArchiveEntryPath } from "./container.js";
import { CTGRAPH_MIMETYPE, Manifest, PublicKeyBundle, verifyManifestSignature } from "./crypto.js";

export type AuthenticityClassification =
  | "genuine_original"
  | "bit_for_bit_copy_of_genuine"
  | "unauthorized_copy"
  | "modified_counterfeit";

export interface AuthenticityReport {
  authentic: boolean;
  classification: AuthenticityClassification;
  containerId: string | null;
  ownerFingerprint: string | null;
  fileSha256: string;
  manifestSha256: string | null;
  integrityRootSha256: string | null;
  activeKeyVersion: number | null;
  signatureValid: boolean;
  manifestValid: boolean;
  keyEnvelopesValid: boolean;
  chunksValid: boolean;
  rollbackDetected: boolean;
  findings: string[];
}

export interface ExternalVersionRecord {
  containerId: string;
  highestSeenKeyVersion: number;
  highestSeenUpdatedAt: string;
  latestManifestSha256: string;
  knownGenuineFileHashes: string[];
}

export async function verifyContainerAuthenticityBuffer(
  buffer: Buffer,
  trustedKeys: PublicKeyBundle[],
  externalRecord?: ExternalVersionRecord
): Promise<AuthenticityReport> {
  const fileSha256 = crypto.createHash("sha256").update(buffer).digest("hex");
  const trustedMap = new Map<string, PublicKeyBundle>();
  for (const pk of trustedKeys) trustedMap.set(pk.fingerprint, pk);

  const findings: string[] = [];
  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(buffer);
    for (const name of Object.keys(zip.files)) {
      if (!zip.files[name].dir) validateArchiveEntryPath(name);
    }
    const mt = await zip.file("mimetype")?.async("string");
    if (mt !== CTGRAPH_MIMETYPE) throw new Error("Invalid mimetype");
  } catch (err) {
    return {
      authentic: false,
      classification: "modified_counterfeit",
      containerId: null,
      ownerFingerprint: null,
      fileSha256,
      manifestSha256: null,
      integrityRootSha256: null,
      activeKeyVersion: null,
      signatureValid: false,
      manifestValid: false,
      keyEnvelopesValid: false,
      chunksValid: false,
      rollbackDetected: false,
      findings: [`malformed_container: ${String(err)}`],
    };
  }

  const manifestBuf = await zip.file("manifest.json")?.async("nodebuffer");
  const treeBuf = await zip.file("integrity/integrity_tree.bin")?.async("nodebuffer");
  const pubBuf = await zip.file("public_key.bin")?.async("nodebuffer");
  const sigBuf = zip.file("signatures/manifest.sig");
  if (!manifestBuf || !treeBuf || !pubBuf) {
    return {
      authentic: false,
      classification: "modified_counterfeit",
      containerId: null,
      ownerFingerprint: null,
      fileSha256,
      manifestSha256: null,
      integrityRootSha256: null,
      activeKeyVersion: null,
      signatureValid: false,
      manifestValid: false,
      keyEnvelopesValid: false,
      chunksValid: false,
      rollbackDetected: false,
      findings: ["modified_manifest: missing control entries"],
    };
  }

  const manifest: Manifest = JSON.parse(manifestBuf.toString("utf8"));
  const manifestSha256 = crypto.createHash("sha256").update(manifestBuf).digest("hex");
  const tree: { entries: Record<string, string>; merkle_root_sha256: string } = JSON.parse(treeBuf.toString("utf8"));
  const pubDoc: PublicKeyBundle = JSON.parse(pubBuf.toString("utf8"));

  let manifestValid = pubDoc.fingerprint === manifest.recipient_fingerprint;
  if (!manifestValid) findings.push("modified_manifest: public_key.bin fingerprint mismatch");

  if (computeMerkleRoot(tree.entries) !== manifest.integrity_root_sha256 || tree.merkle_root_sha256 !== manifest.integrity_root_sha256) {
    manifestValid = false;
    findings.push("modified_manifest: Merkle root mismatch");
  }

  let signatureValid = false;
  let untrustedSigner = false;
  let ownerFingerprint: string | null = null;
  if (!sigBuf) {
    untrustedSigner = true;
    findings.push("invalid_signature: missing manifest.sig");
  } else {
    const sigDoc = JSON.parse(await sigBuf.async("string"));
    ownerFingerprint = sigDoc.signer_fingerprint ?? null;
    if (sigDoc.algorithm !== "ed25519" || !ownerFingerprint || !sigDoc.signature_hex) {
      untrustedSigner = true;
      findings.push("invalid_signature: unsigned or malformed signature");
    } else {
      const trustedPk = trustedMap.get(ownerFingerprint);
      if (!trustedPk) {
        untrustedSigner = true;
        findings.push(`unauthorized_signer: ${ownerFingerprint} is not trusted`);
      } else if (verifyManifestSignature(trustedPk.ed25519_pub_b64, manifestBuf, manifest.integrity_root_sha256, sigDoc.signature_hex)) {
        signatureValid = true;
      } else {
        findings.push("invalid_signature: Ed25519 signature invalid");
      }
    }
  }

  let keyEnvelopesValid = true;
  let foundActive = false;
  for (const name of Object.keys(zip.files)) {
    if (name.startsWith("key_envelopes/envelope_") && name.endsWith(".bin")) {
      const env = JSON.parse(await zip.files[name].async("string"));
      if (env.recipient_fingerprint !== manifest.recipient_fingerprint) {
        keyEnvelopesValid = false;
        findings.push(`incorrect_key_envelope: ${name}`);
      }
      if (env.key_version === manifest.active_key_version) {
        foundActive = true;
        if (env.status === "revoked") {
          keyEnvelopesValid = false;
          findings.push(`incorrect_key_envelope: active ${name} revoked`);
        }
      }
    }
  }
  if (!foundActive) {
    keyEnvelopesValid = false;
    findings.push("incorrect_key_envelope: missing active envelope");
  }

  let chunksValid = true;
  for (const name of Object.keys(zip.files)) {
    if (name.startsWith("encrypted_data/") && name.endsWith(".bin")) {
      const data = await zip.files[name].async("nodebuffer");
      const actual = crypto.createHash("sha256").update(data).digest("hex");
      if (tree.entries[name] !== actual) {
        chunksValid = false;
        findings.push(`corrupted_chunk: ${name}`);
      }
    }
  }

  let rollbackDetected = false;
  if (externalRecord) {
    if (manifest.active_key_version < externalRecord.highestSeenKeyVersion) {
      rollbackDetected = true;
      findings.push("rollback_detected: key version regressed");
    } else if (
      manifest.active_key_version === externalRecord.highestSeenKeyVersion &&
      manifest.updated_at < externalRecord.highestSeenUpdatedAt
    ) {
      rollbackDetected = true;
      findings.push("rollback_detected: updated_at regressed");
    }
  }

  const authentic = signatureValid && manifestValid && keyEnvelopesValid && chunksValid && !rollbackDetected;
  let classification: AuthenticityClassification;
  if (authentic) {
    classification =
      externalRecord && externalRecord.knownGenuineFileHashes.includes(fileSha256)
        ? "bit_for_bit_copy_of_genuine"
        : "genuine_original";
  } else if (untrustedSigner && !rollbackDetected && chunksValid && keyEnvelopesValid && !externalRecord) {
    classification = "unauthorized_copy";
  } else {
    classification = "modified_counterfeit";
  }

  return {
    authentic,
    classification,
    containerId: manifest.container_id,
    ownerFingerprint,
    fileSha256,
    manifestSha256,
    integrityRootSha256: manifest.integrity_root_sha256,
    activeKeyVersion: manifest.active_key_version,
    signatureValid,
    manifestValid,
    keyEnvelopesValid,
    chunksValid,
    rollbackDetected,
    findings,
  };
}
