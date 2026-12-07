import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import anchorHandler, { isAuthorised, runAnchoring } from "../api/registry-anchor.js";
import proofHandler from "../api/registry-proof.js";
import rootsHandler from "../api/registry-roots.js";
import { hashLeaf, verifyInclusion, verifyRootSignature } from "../api/merkle.js";

const originalFetch = globalThis.fetch;
const envNames = [
  "SUPABASE_URL",
  "SUPABASE_SECRET_KEY",
  "CRON_SECRET",
  "ENABLE_REGISTRY_ANCHORING",
  "REGISTRY_SIGNING_PRIVATE_KEY",
  "REGISTRY_SIGNING_PUBLIC_KEY",
  "REGISTRY_SIGNING_KEY_ID",
];
const originalEnv = Object.fromEntries(envNames.map((n) => [n, process.env[n]]));

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const PRIVATE_PEM = privateKey.export({ type: "pkcs8", format: "pem" });
const PUBLIC_PEM = publicKey.export({ type: "spki", format: "pem" });
const CRON_SECRET = "test-cron-secret-0123456789";

function setEnv() {
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_SECRET_KEY = "sb_secret_test";
  process.env.CRON_SECRET = CRON_SECRET;
  process.env.ENABLE_REGISTRY_ANCHORING = "true";
  // Stored the way Vercel keeps multi-line values.
  process.env.REGISTRY_SIGNING_PRIVATE_KEY = PRIVATE_PEM.replace(/\n/g, "\\n");
  process.env.REGISTRY_SIGNING_PUBLIC_KEY = PUBLIC_PEM;
  process.env.REGISTRY_SIGNING_KEY_ID = "fur-registry-test";
}

afterEach(() => {
  globalThis.fetch = originalFetch;
  for (const name of envNames) {
    if (originalEnv[name] === undefined) delete process.env[name];
    else process.env[name] = originalEnv[name];
  }
});

function mockRes() {
  return {
    statusCode: 200,
    body: null,
    headers: {},
    setHeader(k, v) { this.headers[k] = v; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
}

const ok = (json) => ({ ok: true, status: 200, json: async () => json, text: async () => "" });

// A tiny in-memory stand-in for the Supabase tables and functions.
function fakeSupabase({ records, existingRoots = [] }) {
  const db = { roots: [...existingRoots], leaves: [], calls: [] };
  globalThis.fetch = async (url, options = {}) => {
    const path = decodeURIComponent(String(url).replace("https://example.supabase.co/rest/v1/", ""));
    const body = options.body ? JSON.parse(options.body) : null;
    db.calls.push(path);

    if (path.startsWith("rpc/registry_pending_records")) {
      const anchored = new Set(db.leaves.map((l) => `${l.source_table}/${l.source_id}`));
      return ok(records.filter((r) => !anchored.has(`${r.source_table}/${r.source_id}`)));
    }
    if (path.startsWith("rpc/registry_commit_batch")) {
      const latest = db.roots.at(-1);
      if ((latest ? latest.batch_number + 1 : 1) !== body.p_root.batch_number) {
        return { ok: false, status: 400, json: async () => ({}), text: async () => "chain" };
      }
      db.roots.push(body.p_root);
      db.leaves.push(...body.p_leaves.map((l) => ({ ...l, batch_number: body.p_root.batch_number })));
      return ok(body.p_root.batch_number);
    }
    if (path.startsWith("rpc/registry_canonical_payload")) {
      const r = records.find((x) => x.source_table === body.p_source_table && x.source_id === body.p_source_id);
      return ok(r ? r.payload : null);
    }
    if (path.startsWith("registry_roots?") && path.includes("order=batch_number.desc")) {
      return ok([...db.roots].reverse());
    }
    if (path.startsWith("registry_roots?")) {
      const n = Number(path.match(/batch_number=eq\.(\d+)/)[1]);
      return ok(db.roots.filter((r) => r.batch_number === n));
    }
    if (path.startsWith("registry_leaves?") && path.includes("source_id=eq.")) {
      const table = path.match(/source_table=eq\.([^&]+)/)[1];
      const id = path.match(/source_id=eq\.([^&]+)/)[1];
      return ok(db.leaves.filter((l) => l.source_table === table && l.source_id === id));
    }
    if (path.startsWith("registry_leaves?")) {
      const n = Number(path.match(/batch_number=eq\.(\d+)/)[1]);
      return ok(db.leaves.filter((l) => l.batch_number === n).sort((a, b) => a.leaf_index - b.leaf_index));
    }
    if (path.startsWith("verification_records?")) {
      const vid = path.match(/verification_id=eq\.([^&]+)/)[1];
      const r = records.find((x) => x.payload.verification_id === vid);
      return ok(r ? [{ id: Number(r.source_id) }] : []);
    }
    throw new Error(`Unexpected request ${path}`);
  };
  return db;
}

function sampleRecords(count, start = 1) {
  return Array.from({ length: count }, (_, i) => ({
    source_table: "verification_records",
    source_id: String(start + i),
    payload: {
      type: "verification_record",
      verification_id: `FUR-VER-${start + i}`,
      tag_id: "FUR-000001",
      status: "VERIFIED",
      verified_at: "2026-12-06T10:00:00.000000Z",
    },
  }));
}

test("anchor endpoint refuses callers without the cron secret", async () => {
  setEnv();
  const res = mockRes();
  await anchorHandler({ method: "GET", headers: { authorization: "Bearer wrong" } }, res);
  assert.equal(res.statusCode, 401);
  assert.equal(isAuthorised({ headers: {} }), false);
});

test("anchor endpoint stays off until ENABLE_REGISTRY_ANCHORING is true", async () => {
  setEnv();
  process.env.ENABLE_REGISTRY_ANCHORING = "false";
  const res = mockRes();
  await anchorHandler({ method: "GET", headers: { authorization: `Bearer ${CRON_SECRET}` } }, res);
  assert.equal(res.statusCode, 503);
});

test("anchoring signs a batch, then chains the next batch to it", async () => {
  setEnv();
  const records = sampleRecords(5);
  const db = fakeSupabase({ records });

  const first = await runAnchoring({ now: new Date("2026-12-07T02:00:00Z") });
  assert.equal(first.anchored, 5);
  assert.equal(first.batch_number, 1);
  assert.equal(db.roots[0].previous_root_hash, null);
  assert.equal(db.roots[0].public_key_id, "fur-registry-test");
  assert.ok(verifyRootSignature(db.roots[0], db.roots[0].signature, PUBLIC_PEM));

  const nothing = await runAnchoring();
  assert.equal(nothing.anchored, 0);

  records.push(...sampleRecords(2, 6));
  const second = await runAnchoring({ now: new Date("2026-12-08T02:00:00Z") });
  assert.equal(second.batch_number, 2);
  assert.equal(second.anchored, 2);
  assert.equal(db.roots[1].previous_root_hash, db.roots[0].root_hash);
});

test("proof endpoint returns a proof that checks out independently", async () => {
  setEnv();
  const records = sampleRecords(6);
  fakeSupabase({ records });
  await runAnchoring({ now: new Date("2026-12-07T02:00:00Z") });

  const res = mockRes();
  await proofHandler({ method: "GET", query: { verificationId: "FUR-VER-4" } }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.status, "ANCHORED");
  assert.deepEqual(res.body.checks, { record_unchanged: true, included_in_root: true, root_signature_valid: true });

  const b = res.body;
  assert.equal(hashLeaf(b.record), b.leaf.hash);
  assert.ok(verifyInclusion({ leafHash: b.leaf.hash, leafIndex: b.leaf.index, treeSize: b.root.tree_size, proof: b.proof, rootHash: b.root.root_hash }));
  assert.ok(verifyRootSignature(b.root, b.root.signature, PUBLIC_PEM));
});

test("proof endpoint reports MISMATCH when a record is changed after anchoring", async () => {
  setEnv();
  const records = sampleRecords(3);
  fakeSupabase({ records });
  await runAnchoring({ now: new Date("2026-12-07T02:00:00Z") });

  records[1].payload.status = "REVOKED";
  const res = mockRes();
  await proofHandler({ method: "GET", query: { verificationId: "FUR-VER-2" } }, res);
  assert.equal(res.body.status, "MISMATCH");
  assert.equal(res.body.checks.record_unchanged, false);
  assert.equal(res.body.checks.included_in_root, true);
});

test("proof endpoint says PENDING before the next batch and rejects bad IDs", async () => {
  setEnv();
  fakeSupabase({ records: sampleRecords(1) });

  const pending = mockRes();
  await proofHandler({ method: "GET", query: { verificationId: "FUR-VER-1" } }, pending);
  assert.equal(pending.statusCode, 202);
  assert.equal(pending.body.status, "PENDING");

  const bad = mockRes();
  await proofHandler({ method: "GET", query: { verificationId: "x'; drop table" } }, bad);
  assert.equal(bad.statusCode, 400);

  const missing = mockRes();
  await proofHandler({ method: "GET", query: {} }, missing);
  assert.equal(missing.statusCode, 400);
});

test("roots endpoint publishes roots with the public key", async () => {
  setEnv();
  fakeSupabase({ records: sampleRecords(2) });
  await runAnchoring({ now: new Date("2026-12-07T02:00:00Z") });

  const res = mockRes();
  await rootsHandler({ method: "GET", query: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.roots.length, 1);
  assert.equal(res.body.public_key, PUBLIC_PEM.trim());
});
