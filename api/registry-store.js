// Supabase access for the F.U.R Registry Merkle anchoring (server-side only).

export const MAX_BATCH_SIZE = 1000;

export function getSupabaseConfig() {
  const url = String(process.env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
  const secret = String(
    process.env.SUPABASE_SECRET ||
      process.env.SUPABASE_SECRET_KEY ||
      process.env.SUPABASE_SERVICE_ROLE_KEY ||
      ""
  ).trim();
  return { url, secret };
}

function headers(secret, extra = {}) {
  const result = {
    apikey: secret,
    Accept: "application/json",
    "Content-Type": "application/json",
    ...extra,
  };
  if (secret.startsWith("eyJ")) result.Authorization = `Bearer ${secret}`;
  return result;
}

async function request(path, { method = "GET", body, prefer } = {}) {
  const { url, secret } = getSupabaseConfig();
  if (!url || !secret) throw new Error("Supabase is not configured");

  const response = await fetch(`${url}/rest/v1/${path}`, {
    method,
    headers: headers(secret, prefer ? { Prefer: prefer } : {}),
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`Supabase request failed (${response.status}) ${detail}`.trim());
  }
  if (response.status === 201 || response.status === 204) return null;
  return response.json();
}

const enc = encodeURIComponent;

export function fetchPendingRecords(limit = MAX_BATCH_SIZE) {
  return request("rpc/registry_pending_records", { method: "POST", body: { p_limit: limit } });
}

export async function fetchLatestRoot() {
  const rows = await request(
    "registry_roots?select=batch_number,root_hash&order=batch_number.desc&limit=1"
  );
  return rows[0] ?? null;
}

export function commitBatch(root, leaves) {
  return request("rpc/registry_commit_batch", {
    method: "POST",
    body: { p_root: root, p_leaves: leaves },
  });
}

export async function findVerificationRecordId(verificationId) {
  const rows = await request(
    `verification_records?select=id&verification_id=eq.${enc(verificationId)}&limit=1`
  );
  return rows[0] ? String(rows[0].id) : null;
}

export async function fetchLeaf(sourceTable, sourceId) {
  const rows = await request(
    `registry_leaves?select=batch_number,leaf_index,leaf_hash` +
      `&source_table=eq.${enc(sourceTable)}&source_id=eq.${enc(sourceId)}&limit=1`
  );
  return rows[0] ?? null;
}

export function fetchBatchLeafHashes(batchNumber) {
  return request(
    `registry_leaves?select=leaf_index,leaf_hash&batch_number=eq.${enc(batchNumber)}` +
      `&order=leaf_index.asc&limit=${MAX_BATCH_SIZE}`
  );
}

export async function fetchRoot(batchNumber) {
  const rows = await request(
    `registry_roots?select=batch_number,tree_size,root_hash,previous_root_hash,issued_at,algorithm,signature,public_key_id` +
      `&batch_number=eq.${enc(batchNumber)}&limit=1`
  );
  return rows[0] ?? null;
}

export function fetchRecentRoots(limit = 100) {
  return request(
    `registry_roots?select=batch_number,tree_size,root_hash,previous_root_hash,issued_at,algorithm,signature,public_key_id` +
      `&order=batch_number.desc&limit=${Math.min(Math.max(1, limit), 500)}`
  );
}

export function fetchCanonicalPayload(sourceTable, sourceId) {
  return request("rpc/registry_canonical_payload", {
    method: "POST",
    body: { p_source_table: sourceTable, p_source_id: sourceId },
  });
}

export function fetchBatchPayloads(batchNumber) {
  return request("rpc/registry_batch_payloads", {
    method: "POST",
    body: { p_batch_number: batchNumber },
  });
}

export function insertTimestamp(timestamp) {
  return request("registry_root_timestamps", {
    method: "POST",
    body: timestamp,
    prefer: "return=minimal",
  });
}

export async function fetchTimestamp(batchNumber) {
  const rows = await request(
    `registry_root_timestamps?select=tsa_url,digest_hex,gen_time,token_base64` +
      `&batch_number=eq.${enc(batchNumber)}&order=id.asc&limit=1`
  );
  return rows[0] ?? null;
}

// Vercel stores multi-line secrets with literal "\n"; restore real newlines.
export function readPem(name) {
  const value = String(process.env[name] || "").trim();
  return value ? value.replace(/\\n/g, "\n") : "";
}
