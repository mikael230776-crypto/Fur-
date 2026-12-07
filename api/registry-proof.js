import { randomUUID } from "node:crypto";
import { hashLeaf, inclusionProof, verifyInclusion, verifyRootSignature } from "./merkle.js";
import {
  fetchBatchLeafHashes,
  fetchCanonicalPayload,
  fetchLeaf,
  fetchRoot,
  fetchTimestamp,
  findVerificationRecordId,
  readPem,
} from "./registry-store.js";

// GET /api/registry-proof?verificationId=FUR-VER-...
// GET /api/registry-proof?historyId=<passport history uuid>
// Returns everything needed to check, without trusting F.U.R, that the record
// is in a signed batch and has not changed since that batch was published.

const VERIFICATION_ID_PATTERN = /^[A-Za-z0-9._-]{1,80}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function sendError(res, status, code, message, requestId) {
  return res.status(status).json({ ok: false, error: { code, message, requestId } });
}

export async function buildProof({ sourceTable, sourceId }) {
  const leaf = await fetchLeaf(sourceTable, sourceId);
  if (!leaf) return { status: "PENDING" };

  const [root, batchLeaves, payload, timestamp] = await Promise.all([
    fetchRoot(leaf.batch_number),
    fetchBatchLeafHashes(leaf.batch_number),
    fetchCanonicalPayload(sourceTable, sourceId),
    fetchTimestamp(leaf.batch_number).catch(() => null),
  ]);

  if (!root) throw new Error("Batch root is missing");
  const hashes = batchLeaves.map((row) => row.leaf_hash);
  if (hashes.length !== root.tree_size) throw new Error("Batch is incomplete");

  const proof = inclusionProof(hashes, leaf.leaf_index);
  const currentLeafHash = payload ? hashLeaf(payload) : null;
  const publicKeyPem = readPem("REGISTRY_SIGNING_PUBLIC_KEY");

  const checks = {
    record_unchanged: currentLeafHash === leaf.leaf_hash,
    included_in_root: verifyInclusion({
      leafHash: leaf.leaf_hash,
      leafIndex: leaf.leaf_index,
      treeSize: root.tree_size,
      proof,
      rootHash: root.root_hash,
    }),
    root_signature_valid: publicKeyPem
      ? verifyRootSignature(root, root.signature, publicKeyPem)
      : null,
  };

  return {
    status: checks.record_unchanged && checks.included_in_root && checks.root_signature_valid !== false
      ? "ANCHORED"
      : "MISMATCH",
    checks,
    record: payload,
    leaf: { hash: leaf.leaf_hash, index: leaf.leaf_index },
    proof,
    root: {
      batch_number: root.batch_number,
      tree_size: root.tree_size,
      root_hash: root.root_hash,
      previous_root_hash: root.previous_root_hash,
      issued_at: root.issued_at,
      algorithm: root.algorithm,
      signature: root.signature,
      public_key_id: root.public_key_id,
    },
    public_key: publicKeyPem || null,
    timestamp: timestamp
      ? {
          tsa_url: timestamp.tsa_url,
          gen_time: timestamp.gen_time,
          digest_hex: timestamp.digest_hex,
          token_base64: timestamp.token_base64,
        }
      : null,
  };
}

export default async function handler(req, res) {
  const requestId = randomUUID();
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return sendError(res, 405, "METHOD_NOT_ALLOWED", "Only GET is supported", requestId);
  }

  const verificationId = String(req.query?.verificationId || "").trim();
  const historyId = String(req.query?.historyId || "").trim();

  let target;
  try {
    if (verificationId) {
      if (!VERIFICATION_ID_PATTERN.test(verificationId)) {
        return sendError(res, 400, "INVALID_ID", "Verification ID is not valid", requestId);
      }
      const sourceId = await findVerificationRecordId(verificationId);
      if (!sourceId) return sendError(res, 404, "NOT_FOUND", "Record not found", requestId);
      target = { sourceTable: "verification_records", sourceId };
    } else if (historyId) {
      if (!UUID_PATTERN.test(historyId)) {
        return sendError(res, 400, "INVALID_ID", "History ID is not valid", requestId);
      }
      target = { sourceTable: "dpp_passport_history", sourceId: historyId.toLowerCase() };
    } else {
      return sendError(res, 400, "MISSING_ID", "Give verificationId or historyId", requestId);
    }

    const result = await buildProof(target);
    if (result.status === "PENDING") {
      return res.status(202).json({
        ok: true,
        requestId,
        status: "PENDING",
        message: "This record will be included in the next signed batch.",
      });
    }
    return res.status(200).json({ ok: true, requestId, ...result });
  } catch (error) {
    console.error("Registry proof failed:", error.message);
    return sendError(res, 500, "PROOF_FAILED", "Proof could not be built", requestId);
  }
}
