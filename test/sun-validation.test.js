import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import handler, { validateSunMac } from "../api/verify.js";
import { aesCmac, truncateSdmMac } from "../api/sun-crypto.js";

const originalFetch = globalThis.fetch;
const environmentNames = [
  "SUPABASE_URL",
  "SUPABASE_SECRET_KEY",
  "ENABLE_SUN_VALIDATION",
  "SUN_SDM_FILE_READ_KEY"
];
const originalEnvironment = Object.fromEntries(
  environmentNames.map((name) => [name, process.env[name]])
);

function response(json) {
  return { ok: true, status: 200, json: async () => json, text: async () => "" };
}

function mockRes() {
  return {
    statusCode: 200,
    body: null,
    setHeader() {},
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; }
  };
}

afterEach(() => {
  globalThis.fetch = originalFetch;
  for (const name of environmentNames) {
    if (originalEnvironment[name] === undefined) delete process.env[name];
    else process.env[name] = originalEnvironment[name];
  }
});

test("validates a deterministic NTAG 424 DNA SUN MAC", () => {
  assert.equal(
    validateSunMac(
      "044617DA291D90",
      "000001",
      "7355fad4c9c2d0bb",
      "00000000000000000000000000000000"
    ),
    true
  );
  assert.equal(
    validateSunMac(
      "044617DA291D90",
      "000001",
      "7355fad4c9c2d0ba",
      "00000000000000000000000000000000"
    ),
    false
  );
});

test("uses the counter as the tag mirrors it (MSB first), per NXP AN12196", () => {
  // AN12196 example: key 5ACE..., UID 04C767F2066180, counter 1.
  // The tag shows the counter as "000001"; the session vector uses 010000,
  // which gives the published session key 3A3E8110E05311F7A3FCF0D969BF2B48.
  const key = "5ACE7E50AB65D5D51FD5BF5A16B8205B";
  const sessionKey = aesCmac(
    Buffer.from(key, "hex"),
    Buffer.from("3CC30001008004C767F2066180010000", "hex")
  );
  assert.equal(sessionKey.toString("hex").toUpperCase(), "3A3E8110E05311F7A3FCF0D969BF2B48");
  const mac = truncateSdmMac(aesCmac(sessionKey, Buffer.alloc(0))).toString("hex");
  assert.equal(validateSunMac("04C767F2066180", "000001", mac, key), true);
  // The reversed form is what the tag never sends, so it must not validate.
  assert.equal(validateSunMac("04C767F2066180", "010000", mac, key), false);
});

test("requires SUN data when validation is enabled", async () => {
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_SECRET_KEY = "secret";
  process.env.ENABLE_SUN_VALIDATION = "true";
  process.env.SUN_SDM_FILE_READ_KEY = "00000000000000000000000000000000";
  let called = false;
  globalThis.fetch = async () => { called = true; };

  const res = mockRes();
  await handler({ query: { tagId: "FUR-000001" } }, res);

  assert.equal(res.statusCode, 400);
  assert.equal(res.body.message, "Missing SUN authentication data");
  assert.equal(called, false);
});

test("rejects a valid SUN MAC when its UID belongs to another tag", async () => {
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_SECRET_KEY = "secret";
  process.env.ENABLE_SUN_VALIDATION = "true";
  process.env.SUN_SDM_FILE_READ_KEY = "00000000000000000000000000000000";
  globalThis.fetch = async () => response([{
    tag_id: "FUR-000001",
    tag_uid: "04-00-00-00-00-00-00",
    status: "ACTIVE"
  }]);

  const res = mockRes();
  await handler({ query: {
    tagId: "FUR-000001",
    uid: "044617DA291D90",
    ctr: "000001",
    cmac: "7355fad4c9c2d0bb"
  } }, res);

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.status, "NOT_VERIFIED");
  assert.match(res.body.message, /UID does not match/);
});

test("a genuine SUN tap verifies end to end and records its counter", async () => {
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_SECRET_KEY = "secret";
  process.env.ENABLE_SUN_VALIDATION = "true";
  const key = "000102030405060708090A0B0C0D0E0F";
  process.env.SUN_SDM_FILE_READ_KEY = key;

  // A real tag would send this: UID, counter 3 in display order, and its MAC.
  const uid = "044A17DA291D90";
  const sessionKey = aesCmac(
    Buffer.from(key, "hex"),
    Buffer.concat([Buffer.from("3cc300010080", "hex"), Buffer.from(uid, "hex"), Buffer.from("030000", "hex")])
  );
  const cmac = truncateSdmMac(aesCmac(sessionKey, Buffer.alloc(0))).toString("hex").toUpperCase();

  let counterBody = null;
  globalThis.fetch = async (url, options = {}) => {
    const href = String(url);
    if (href.includes("/rpc/accept_ntag424_counter")) {
      counterBody = JSON.parse(options.body);
      return response(true);
    }
    if (href.includes("/nfc_tags")) {
      return response([{ tag_id: "FUR-000003", tag_uid: "04-4A-17-DA-29-1D-90", status: "ACTIVE" }]);
    }
    if (href.includes("/Products")) {
      return response([{ tag_id: "FUR-000003", product: "Organic Cotton Backpack", brand: "Example Brand Ltd", status: "VERIFIED" }]);
    }
    if (href.includes("/verification_records")) {
      return response([{ verification_id: "VR-test", tag_id: "FUR-000003", created_at: "2026-12-07T20:00:00Z", status: "VERIFIED", product: "Organic Cotton Backpack", brand: "Example Brand Ltd" }]);
    }
    return response([]);
  };

  const res = mockRes();
  await handler({ query: { tagId: "FUR-000003", uid, ctr: "000003", cmac } }, res);

  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.status, "VERIFIED");
  assert.deepEqual(counterBody, { p_uid: uid, p_counter: 3 });
});
