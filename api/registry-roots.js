import { randomUUID } from "node:crypto";
import { fetchRecentRoots, readPem } from "./registry-store.js";

// GET /api/registry-roots — public list of signed batch roots plus the public
// key, so anyone can keep their own copy and spot a rewritten history.

export default async function handler(req, res) {
  const requestId = randomUUID();
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ ok: false, error: { code: "METHOD_NOT_ALLOWED", requestId } });
  }

  try {
    const limit = Number.parseInt(String(req.query?.limit || "100"), 10);
    const roots = await fetchRecentRoots(Number.isFinite(limit) ? limit : 100);
    res.setHeader("Cache-Control", "public, max-age=300");
    return res.status(200).json({
      ok: true,
      requestId,
      issuer: "F.U.R Registry",
      algorithm: "sha256-rfc9162",
      signature_algorithm: "ed25519",
      public_key: readPem("REGISTRY_SIGNING_PUBLIC_KEY") || null,
      roots,
    });
  } catch (error) {
    console.error("Registry roots failed:", error.message);
    res.setHeader("Cache-Control", "no-store");
    return res.status(500).json({ ok: false, error: { code: "ROOTS_FAILED", requestId } });
  }
}
