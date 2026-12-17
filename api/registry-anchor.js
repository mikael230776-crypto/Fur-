import { randomUUID, timingSafeEqual } from "node:crypto";
import { buildBatch } from "./merkle.js";
import {
  MAX_BATCH_SIZE,
  commitBatch,
  fetchLatestRoot,
  fetchPendingRecords,
  fetchRoot,
  fetchTimestamp,
  insertTimestamp,
  readPem,
} from "./registry-store.js";
import { DEFAULT_TSA_URL, requestTimestamp } from "./registry-timestamp.js";
import { githubPublishEnabled, publishRootToGitHub } from "./registry-publish.js";
import { runAudit } from "./registry-audit.js";
import { sendAlert } from "./registry-alert.js";

// Scheduled job (Vercel Cron daily, or Supabase pg_cron hourly). Each run:
//   1. puts every not-yet-anchored verification record and passport version
//      into a new Merkle batch, signs the root and stores it
//   2. gets an independent RFC 3161 timestamp for the new root
//   3. publishes the root to the public GitHub repo (if a token is set)
//   4. re-checks the last 7 batches from scratch
//   5. sends an alert if anything failed or no longer matches (if set up)
// Off unless ENABLE_REGISTRY_ANCHORING=true.

export function anchoringEnabled() {
  return process.env.ENABLE_REGISTRY_ANCHORING === "true";
}

export function timestampsEnabled() {
  return process.env.REGISTRY_TIMESTAMPS !== "off";
}

export function isAuthorised(req) {
  const expected = String(process.env.CRON_SECRET || "");
  if (expected.length < 16) return false;
  const given = Buffer.from(String(req.headers?.authorization || ""));
  const wanted = Buffer.from(`Bearer ${expected}`);
  return given.length === wanted.length && timingSafeEqual(given, wanted);
}

export async function runAnchoring({ now = new Date() } = {}) {
  const privateKeyPem = readPem("REGISTRY_SIGNING_PRIVATE_KEY");
  const publicKeyId = String(process.env.REGISTRY_SIGNING_KEY_ID || "").trim();
  if (!privateKeyPem || !publicKeyId) {
    throw new Error("Registry signing key is not configured");
  }

  const pending = await fetchPendingRecords(MAX_BATCH_SIZE);
  if (!Array.isArray(pending) || pending.length === 0) {
    return { anchored: 0, batch_number: null, root: null, pending: 0 };
  }

  const missing = pending.find((entry) => entry.payload === null || entry.payload === undefined);
  if (missing) {
    throw new Error(`Record ${missing.source_table}/${missing.source_id} has no canonical payload`);
  }

  const latest = await fetchLatestRoot();
  const batch = buildBatch(pending, {
    batchNumber: latest ? Number(latest.batch_number) + 1 : 1,
    previousRootHash: latest ? latest.root_hash : null,
    issuedAt: now.toISOString(),
    privateKeyPem,
  });
  const root = { ...batch.root, public_key_id: publicKeyId };

  await commitBatch(root, batch.leaves);

  return {
    anchored: batch.leaves.length,
    batch_number: root.batch_number,
    root_hash: root.root_hash,
    root,
    more_pending: pending.length === MAX_BATCH_SIZE,
  };
}

export async function runScheduledJob({ now = new Date(), requestId = randomUUID() } = {}) {
  const problems = [];
  const result = { anchoring: null, timestamp: null, github: null, audit: null, alert: null };

  try {
    const anchoring = await runAnchoring({ now });
    const { root, ...summary } = anchoring;
    result.anchoring = summary;

    if (root && timestampsEnabled()) {
      try {
        const timestamp = await requestTimestamp(root, {
          tsaUrl: process.env.REGISTRY_TSA_URL || DEFAULT_TSA_URL,
        });
        await insertTimestamp(timestamp);
        result.timestamp = { gen_time: timestamp.gen_time, tsa_url: timestamp.tsa_url };
        root.__timestamp = timestamp;
      } catch (error) {
        problems.push(`Timestamp for batch ${root.batch_number} failed: ${error.message}`);
      }
    }

    if (root && githubPublishEnabled()) {
      try {
        const { __timestamp: timestamp = null, ...publicRoot } = root;
        result.github = await publishRootToGitHub(publicRoot, timestamp);
      } catch (error) {
        problems.push(`Publishing batch ${root.batch_number} to GitHub failed: ${error.message}`);
      }
    } else if (!root && githubPublishEnabled()) {
      // No new batch this run: make sure the latest batch is on GitHub too.
      // Catches a batch made before the token was set, or one whose publish
      // failed. GitHub answers 422 when the file already exists, which is fine.
      let latest = null;
      try {
        latest = await fetchLatestRoot();
        if (latest) {
          const fullRoot = await fetchRoot(latest.batch_number);
          const timestamp = await fetchTimestamp(latest.batch_number);
          if (fullRoot) result.github = await publishRootToGitHub(fullRoot, timestamp);
        }
      } catch (error) {
        problems.push(`Publishing batch ${latest?.batch_number ?? "?"} to GitHub failed: ${error.message}`);
      }
    }

    // Records still waiting after this run (only non-zero when over the batch limit).
    const stillPending = anchoring.more_pending ? MAX_BATCH_SIZE : 0;
    try {
      result.audit = await runAudit({ pendingCount: stillPending, now });
      problems.push(...result.audit.problems);
    } catch (error) {
      problems.push(`Audit could not run: ${error.message}`);
    }
  } catch (error) {
    problems.push(`Anchoring failed: ${error.message}`);
  }

  if (problems.length) {
    result.alert = await sendAlert(problems, { requestId }).catch((error) => ({ sent: [], failed: [error.message] }));
  }

  return { ok: problems.length === 0, problems, ...result };
}

export default async function handler(req, res) {
  const requestId = randomUUID();
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ ok: false, error: { code: "METHOD_NOT_ALLOWED", requestId } });
  }

  if (!isAuthorised(req)) {
    return res.status(401).json({ ok: false, error: { code: "UNAUTHORISED", requestId } });
  }

  if (!anchoringEnabled()) {
    return res.status(503).json({ ok: false, error: { code: "ANCHORING_DISABLED", requestId } });
  }

  const outcome = await runScheduledJob({ requestId });
  if (outcome.problems.length) console.error("Registry job problems:", outcome.problems.join(" | "));
  return res.status(outcome.anchoring ? 200 : 500).json({ requestId, ...outcome });
}
