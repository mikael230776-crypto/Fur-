import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { buildTimestampRequest, parseTimestampResponse, requestTimestamp, rootDigest } from "../api/registry-timestamp.js";
import { publishRootToGitHub, rootFilePath, rootFileContent, githubPublishEnabled } from "../api/registry-publish.js";
import { formatAlert, sendAlert } from "../api/registry-alert.js";
import { runAudit } from "../api/registry-audit.js";
import { runScheduledJob } from "../api/registry-anchor.js";
import { buildBatch, hashLeaf } from "../api/merkle.js";

const originalFetch = globalThis.fetch;
const envNames = [
  "SUPABASE_URL", "SUPABASE_SECRET_KEY", "REGISTRY_SIGNING_PRIVATE_KEY", "REGISTRY_SIGNING_PUBLIC_KEY",
  "REGISTRY_SIGNING_KEY_ID", "REGISTRY_GITHUB_TOKEN", "REGISTRY_GITHUB_REPO", "RESEND_API_KEY",
  "ALERT_EMAIL_TO", "ALERT_WEBHOOK_URL", "REGISTRY_TIMESTAMPS", "REGISTRY_TSA_URL",
];
const originalEnv = Object.fromEntries(envNames.map((n) => [n, process.env[n]]));
afterEach(() => {
  globalThis.fetch = originalFetch;
  for (const n of envNames) {
    if (originalEnv[n] === undefined) delete process.env[n];
    else process.env[n] = originalEnv[n];
  }
});

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const PRIVATE_PEM = privateKey.export({ type: "pkcs8", format: "pem" });
const PUBLIC_PEM = publicKey.export({ type: "spki", format: "pem" });
// A real RFC 3161 reply made by an OpenSSL time-stamping authority (status granted).
const TSA_REPLY = Buffer.from(
  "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",
  "base64"
);

const ROOT = {
  batch_number: 1, tree_size: 4, root_hash: "a".repeat(64), previous_root_hash: null,
  issued_at: "2026-12-07T02:17:00.000Z", signature: "c2ln", public_key_id: "fur-registry-test",
};

const ok = (json, status = 200) => ({ ok: status < 400, status, json: async () => json, text: async () => "", arrayBuffer: async () => json });

test("timestamp request is DER that starts with version 1 and the SHA-256 digest", () => {
  const digest = rootDigest(ROOT);
  const request = buildTimestampRequest(digest, Buffer.from("0102030405060708", "hex"));
  assert.equal(request[0], 0x30);
  assert.ok(request.includes(digest));
  assert.ok(request.includes(Buffer.from([0x02, 0x01, 0x01])));
  assert.throws(() => buildTimestampRequest(Buffer.alloc(31)));
});

test("timestamp digest covers the whole signed statement, not just the root hash", () => {
  assert.notEqual(rootDigest(ROOT).toString("hex"), rootDigest({ ...ROOT, batch_number: 2 }).toString("hex"));
});

test("a real time-stamping reply is read as granted, with its time", () => {
  const parsed = parseTimestampResponse(TSA_REPLY);
  assert.equal(parsed.granted, true);
  assert.equal(parsed.status, 0);
  assert.match(parsed.genTime, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
});

test("a refused time-stamping reply is rejected", async () => {
  const refused = Buffer.from([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02]);
  assert.equal(parseTimestampResponse(refused).granted, false);
  globalThis.fetch = async () => ok(refused);
  await assert.rejects(requestTimestamp(ROOT, { tsaUrl: "https://tsa.example" }), /refused/);
});

test("requestTimestamp posts a timestamp query and returns the token", async () => {
  let sent;
  const fetchImpl = async (url, options) => {
    sent = { url, options };
    return ok(TSA_REPLY);
  };
  const result = await requestTimestamp(ROOT, { tsaUrl: "https://tsa.example", fetchImpl });
  assert.equal(sent.options.headers["Content-Type"], "application/timestamp-query");
  assert.equal(result.digest_hex, rootDigest(ROOT).toString("hex"));
  assert.equal(Buffer.from(result.token_base64, "base64").equals(TSA_REPLY), true);
});

test("GitHub publishing writes one file per batch and never overwrites", async () => {
  delete process.env.REGISTRY_GITHUB_TOKEN;
  assert.equal(githubPublishEnabled(), false);
  process.env.REGISTRY_GITHUB_TOKEN = "github_pat_test";
  assert.equal(rootFilePath(12), "registry-roots/batch-000012.json");

  let request;
  const created = await publishRootToGitHub(ROOT, null, {
    fetchImpl: async (url, options) => {
      request = { url, options };
      return ok({ commit: { sha: "abc123" } }, 201);
    },
  });
  assert.equal(request.options.method, "PUT");
  assert.match(request.url, /repos\/mikael230776-crypto\/fur-\/contents\/registry-roots\/batch-000001\.json$/);
  const file = JSON.parse(Buffer.from(JSON.parse(request.options.body).content, "base64").toString("utf8"));
  assert.equal(file.root_hash, ROOT.root_hash);
  assert.equal(created.commit, "abc123");

  const existing = await publishRootToGitHub(ROOT, null, { fetchImpl: async () => ok({}, 422) });
  assert.equal(existing.alreadyPublished, true);
});

test("published root file holds no secrets", () => {
  const text = rootFileContent(ROOT, { tsa_url: "x", gen_time: "y", token_base64: "z" });
  assert.equal(/PRIVATE|secret|SUPABASE/i.test(text), false);
});

test("alerts go to every configured channel and to none when unset", async () => {
  const none = await sendAlert(["Something"], {}, { fetchImpl: async () => { throw new Error("should not send"); } });
  assert.deepEqual(none.sent, []);

  process.env.RESEND_API_KEY = "re_test";
  process.env.ALERT_EMAIL_TO = "contact@furfreedomunityrespect.com";
  process.env.ALERT_WEBHOOK_URL = "https://hooks.example/abc";
  const calls = [];
  const result = await sendAlert(["Batch 3: root signature is not valid"], { requestId: "r1" }, {
    fetchImpl: async (url, options) => { calls.push({ url, body: JSON.parse(options.body) }); return ok({}); },
  });
  assert.deepEqual(result.sent, ["email", "webhook"]);
  assert.equal(calls[0].url, "https://api.resend.com/emails");
  assert.deepEqual(calls[0].body.to, ["contact@furfreedomunityrespect.com"]);
  assert.match(calls[0].body.text, /root signature is not valid/);
  assert.match(formatAlert(["a", "b"]).subject, /2 problem/);
});

// In-memory Supabase for audit and scheduled-job tests.
function fakeDb(records) {
  const db = { roots: [], leaves: [], timestamps: [] };
  globalThis.fetch = async (url, options = {}) => {
    const href = String(url);
    if (href.startsWith("https://tsa.example")) return ok(TSA_REPLY);
    const path = decodeURIComponent(href.replace("https://example.supabase.co/rest/v1/", ""));
    const body = options.body ? JSON.parse(options.body) : null;
    if (path.startsWith("rpc/registry_pending_records")) {
      const done = new Set(db.leaves.map((l) => `${l.source_table}/${l.source_id}`));
      return ok(records.filter((r) => !done.has(`${r.source_table}/${r.source_id}`)));
    }
    if (path.startsWith("rpc/registry_commit_batch")) {
      db.roots.push(body.p_root);
      db.leaves.push(...body.p_leaves.map((l) => ({ ...l, batch_number: body.p_root.batch_number })));
      return ok(body.p_root.batch_number);
    }
    if (path.startsWith("rpc/registry_batch_payloads")) {
      return ok(db.leaves.filter((l) => l.batch_number === body.p_batch_number).map((l) => ({
        ...l,
        payload: records.find((r) => r.source_table === l.source_table && r.source_id === l.source_id)?.payload ?? null,
      })));
    }
    if (path.startsWith("registry_root_timestamps")) {
      if ((options.method || "GET") === "GET") {
        const n = Number((path.match(/batch_number=eq\.(\d+)/) || [])[1]);
        return ok(db.timestamps.filter((t) => t.batch_number === n).slice(0, 1));
      }
      db.timestamps.push(body);
      return ok(null, 201);
    }
    if (path.startsWith("registry_roots?") && /batch_number=eq\./.test(path)) {
      const n = Number(path.match(/batch_number=eq\.(\d+)/)[1]);
      return ok(db.roots.filter((r) => r.batch_number === n).slice(0, 1));
    }
    if (path.startsWith("registry_roots?")) {
      const limit = Number((path.match(/limit=(\d+)/) || [])[1] || 100);
      return ok([...db.roots].reverse().slice(0, limit));
    }
    throw new Error(`Unexpected ${path}`);
  };
  return db;
}

function setEnv() {
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_SECRET_KEY = "sb_secret_test";
  process.env.REGISTRY_SIGNING_PRIVATE_KEY = PRIVATE_PEM;
  process.env.REGISTRY_SIGNING_PUBLIC_KEY = PUBLIC_PEM;
  process.env.REGISTRY_SIGNING_KEY_ID = "fur-registry-test";
  process.env.REGISTRY_TSA_URL = "https://tsa.example";
}

const records = (n, start = 1) => Array.from({ length: n }, (_, i) => ({
  source_table: "verification_records", source_id: String(start + i),
  payload: { type: "verification_record", verification_id: `VR-${start + i}`, status: "VERIFIED" },
}));

test("scheduled job anchors, timestamps, audits and stays quiet when all is well", async () => {
  setEnv();
  const data = records(4);
  const db = fakeDb(data);
  let alerted = false;
  process.env.ALERT_WEBHOOK_URL = "https://hooks.example/abc";
  const original = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).startsWith("https://hooks.example")) { alerted = true; return ok({}); }
    return original(url, options);
  };

  const outcome = await runScheduledJob({ now: new Date("2026-12-08T02:17:00Z") });
  assert.equal(outcome.ok, true, outcome.problems.join("; "));
  assert.equal(outcome.anchoring.anchored, 4);
  assert.equal(db.timestamps.length, 1);
  assert.equal(db.timestamps[0].batch_number, 1);
  assert.equal(outcome.audit.ok, true);
  assert.equal(alerted, false);
});

test("audit catches a record changed after anchoring and the job sends an alert", async () => {
  setEnv();
  const data = records(3);
  fakeDb(data);
  await runScheduledJob({ now: new Date("2026-12-08T02:17:00Z") });

  data[1].payload.status = "REVOKED";
  const audit = await runAudit();
  assert.equal(audit.ok, false);
  assert.match(audit.problems[0], /verification_records 2 has changed/);

  process.env.ALERT_WEBHOOK_URL = "https://hooks.example/abc";
  const original = globalThis.fetch;
  let alertBody = null;
  globalThis.fetch = async (url, options) => {
    if (String(url).startsWith("https://hooks.example")) { alertBody = JSON.parse(options.body).text; return ok({}); }
    return original(url, options);
  };
  const outcome = await runScheduledJob({ now: new Date("2026-12-09T02:17:00Z") });
  assert.equal(outcome.ok, false);
  assert.match(alertBody, /has changed since it was anchored/);
});

test("a failed timestamp does not stop the batch, but raises an alert", async () => {
  setEnv();
  fakeDb(records(2));
  const original = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (String(url).startsWith("https://tsa.example")) return ok(Buffer.alloc(0), 503);
    return original(url, options);
  };
  const outcome = await runScheduledJob({ now: new Date("2026-12-08T02:17:00Z") });
  assert.equal(outcome.anchoring.anchored, 2);
  assert.equal(outcome.ok, false);
  assert.match(outcome.problems[0], /Timestamp for batch 1 failed/);
});

test("audit flags a broken chain link and a bad signature", async () => {
  setEnv();
  const data = records(2);
  const db = fakeDb(data);
  const sign = (n, prev, entries) => buildBatch(entries, {
    batchNumber: n, previousRootHash: prev, issuedAt: "2026-12-07T02:17:00.000Z", privateKeyPem: PRIVATE_PEM,
  });
  const b1 = sign(1, null, [data[0]]);
  const b2 = sign(2, "f".repeat(64), [data[1]]);
  db.roots.push(b1.root, { ...b2.root, signature: b1.root.signature });
  db.leaves.push({ ...b1.leaves[0], batch_number: 1 }, { ...b2.leaves[0], batch_number: 2 });
  assert.equal(hashLeaf(data[1].payload), b2.leaves[0].leaf_hash);

  const audit = await runAudit();
  assert.ok(audit.problems.some((p) => /Batch 2: root signature is not valid/.test(p)));
  assert.ok(audit.problems.some((p) => /Batch 2: does not link to batch 1/.test(p)));
});

test("a batch made before the GitHub token was set is published on a later run", async () => {
  setEnv();
  delete process.env.REGISTRY_GITHUB_TOKEN;
  delete process.env.ALERT_WEBHOOK_URL;
  fakeDb(records(4));
  const first = await runScheduledJob({ now: new Date("2026-12-08T02:17:00Z") });
  assert.equal(first.anchoring.anchored, 4);
  assert.equal(first.github, null);

  process.env.REGISTRY_GITHUB_TOKEN = "github_pat_test";
  process.env.REGISTRY_GITHUB_REPO = "example/repo";
  process.env.REGISTRY_GITHUB_BRANCH = "registry-roots";
  const original = globalThis.fetch;
  const puts = [];
  let exists = false;
  globalThis.fetch = async (url, options = {}) => {
    if (String(url).startsWith("https://api.github.com/")) {
      puts.push({ url: String(url), body: JSON.parse(options.body) });
      if (exists) return ok({ message: "sha wasn't supplied" }, 422);
      exists = true;
      return ok({ commit: { sha: "abc123" } }, 201);
    }
    return original(url, options);
  };
  try {
    const second = await runScheduledJob({ now: new Date("2026-12-08T03:17:00Z") });
    assert.equal(second.ok, true, second.problems.join("; "));
    assert.equal(second.anchoring.anchored, 0);
    assert.deepEqual(second.github, { path: "registry-roots/batch-000001.json", alreadyPublished: false, commit: "abc123" });
    assert.match(puts[0].url, /contents\/registry-roots\/batch-000001\.json$/);
    assert.equal(puts[0].body.branch, "registry-roots");
    const file = JSON.parse(Buffer.from(puts[0].body.content, "base64").toString("utf8"));
    assert.equal(file.batch_number, 1);
    assert.equal(file.tree_size, 4);
    assert.ok(file.timestamp && file.timestamp.token_base64, "timestamp travels with the root");

    const third = await runScheduledJob({ now: new Date("2026-12-08T04:17:00Z") });
    assert.equal(third.ok, true, third.problems.join("; "));
    assert.equal(third.github.alreadyPublished, true);
  } finally {
    delete process.env.REGISTRY_GITHUB_TOKEN;
    delete process.env.REGISTRY_GITHUB_REPO;
    delete process.env.REGISTRY_GITHUB_BRANCH;
  }
});
