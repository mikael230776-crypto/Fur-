import { createHash, randomBytes } from "node:crypto";
import { canonicalJson, rootStatement } from "./merkle.js";

// Independent RFC 3161 timestamps for F.U.R Registry roots.
// A third-party time-stamping authority (TSA) signs "this exact root statement
// existed at this time". The date then does not rest on F.U.R's word.
// Anyone can check a token with OpenSSL (see docs/registry-merkle-anchoring.md).

export const DEFAULT_TSA_URL = "http://timestamp.digicert.com";
const SHA256_OID = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  while (length > 0) {
    bytes.unshift(length & 0xff);
    length >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derInteger(bytes) {
  let body = Buffer.from(bytes);
  while (body.length > 1 && body[0] === 0 && body[1] < 0x80) body = body.subarray(1);
  if (body[0] >= 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return der(0x02, body);
}

// The 32 bytes that get timestamped: SHA-256 of the signed root statement.
export function rootDigest(root) {
  return createHash("sha256").update(canonicalJson(rootStatement(root)), "utf8").digest();
}

export function buildTimestampRequest(digest, nonce = randomBytes(8)) {
  if (!Buffer.isBuffer(digest) || digest.length !== 32) {
    throw new TypeError("Digest must be 32 bytes (SHA-256)");
  }
  const algorithm = der(0x30, Buffer.concat([Buffer.from(SHA256_OID), Buffer.from([0x05, 0x00])]));
  const imprint = der(0x30, Buffer.concat([algorithm, der(0x04, digest)]));
  const body = Buffer.concat([
    derInteger([1]),
    imprint,
    derInteger(nonce),
    Buffer.from([0x01, 0x01, 0xff]),
  ]);
  return der(0x30, body);
}

function readHeader(buffer, offset) {
  const tag = buffer[offset];
  let length = buffer[offset + 1];
  let headerLength = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("Unsupported DER length");
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + buffer[offset + 2 + i];
    headerLength += count;
  }
  if (offset + headerLength + length > buffer.length) throw new Error("Truncated DER");
  return { tag, start: offset + headerLength, end: offset + headerLength + length };
}

// Reads PKIStatus (0 granted, 1 granted with mods) and the token's genTime.
export function parseTimestampResponse(response) {
  const buffer = Buffer.from(response);
  const outer = readHeader(buffer, 0);
  if (outer.tag !== 0x30) throw new Error("Timestamp response is not a SEQUENCE");
  const statusInfo = readHeader(buffer, outer.start);
  const status = readHeader(buffer, statusInfo.start);
  if (status.tag !== 0x02) throw new Error("Timestamp response has no status");
  const statusValue = buffer.readUIntBE(status.start, status.end - status.start);
  const granted = statusValue === 0 || statusValue === 1;
  const hasToken = statusInfo.end < outer.end;

  let genTime = null;
  if (granted && hasToken) {
    // The first GeneralizedTime (tag 0x18) inside the token is TSTInfo.genTime.
    for (let i = statusInfo.end; i < buffer.length - 2; i += 1) {
      if (buffer[i] === 0x18 && buffer[i + 1] >= 15 && buffer[i + 1] <= 24) {
        const text = buffer.subarray(i + 2, i + 2 + buffer[i + 1]).toString("latin1");
        const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(text);
        if (match) {
          const [, y, mo, d, h, mi, s, frac] = match;
          genTime = `${y}-${mo}-${d}T${h}:${mi}:${s}.${(frac || "0").padEnd(3, "0").slice(0, 3)}Z`;
          break;
        }
      }
    }
  }

  return { granted: granted && hasToken, status: statusValue, genTime };
}

export async function requestTimestamp(root, { tsaUrl = DEFAULT_TSA_URL, fetchImpl = fetch } = {}) {
  const digest = rootDigest(root);
  const response = await fetchImpl(tsaUrl, {
    method: "POST",
    headers: { "Content-Type": "application/timestamp-query", Accept: "application/timestamp-reply" },
    body: buildTimestampRequest(digest),
  });
  if (!response.ok) throw new Error(`Time-stamping service answered ${response.status}`);

  const token = Buffer.from(await response.arrayBuffer());
  const parsed = parseTimestampResponse(token);
  if (!parsed.granted) throw new Error(`Time-stamping service refused (status ${parsed.status})`);

  return {
    batch_number: root.batch_number,
    tsa_url: tsaUrl,
    digest_hex: digest.toString("hex"),
    gen_time: parsed.genTime,
    token_base64: token.toString("base64"),
  };
}
