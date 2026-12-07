#!/usr/bin/env node
// Creates the F.U.R Registry Ed25519 signing key pair.
//
//   node tools/registry-keygen.mjs
//
// Writes registry-signing-private.pem and registry-signing-public.pem in the
// current folder. Put the private key ONLY in Vercel (REGISTRY_SIGNING_PRIVATE_KEY,
// Sensitive) and in your offline backup. Never commit it. The public key is
// safe to publish.

import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";

const privatePath = "registry-signing-private.pem";
const publicPath = "registry-signing-public.pem";

if (existsSync(privatePath) || existsSync(publicPath)) {
  console.error("Key files already exist here. Move them first; this tool never overwrites keys.");
  process.exit(1);
}

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
const publicPem = publicKey.export({ type: "spki", format: "pem" });
const keyId = `fur-registry-${createHash("sha256").update(publicPem).digest("hex").slice(0, 16)}`;

writeFileSync(privatePath, privatePem, { mode: 0o600 });
writeFileSync(publicPath, publicPem);

console.log(`Created ${privatePath} (keep secret) and ${publicPath}`);
console.log(`REGISTRY_SIGNING_KEY_ID=${keyId}`);
