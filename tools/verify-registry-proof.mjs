#!/usr/bin/env node
// Independent check of a F.U.R Registry proof. Needs only Node.js, not F.U.R.
//
//   node tools/verify-registry-proof.mjs proof.json [public-key.pem]
//
// proof.json is the JSON returned by /api/registry-proof. If no public key file
// is given, the key inside the proof is used (better: use a copy you saved
// yourself from /api/registry-roots or the F.U.R GitHub repo).

import { readFileSync } from "node:fs";
import { hashLeaf, verifyInclusion, verifyRootSignature } from "../api/merkle.js";

const [, , proofPath, keyPath] = process.argv;
if (!proofPath) {
  console.error("Usage: node tools/verify-registry-proof.mjs proof.json [public-key.pem]");
  process.exit(2);
}

const data = JSON.parse(readFileSync(proofPath, "utf8"));
const publicKey = keyPath ? readFileSync(keyPath, "utf8") : data.public_key;

const recordHash = hashLeaf(data.record);
const checks = {
  "Record matches its anchored hash": recordHash === data.leaf.hash,
  "Hash is included in the batch root": verifyInclusion({
    leafHash: data.leaf.hash,
    leafIndex: data.leaf.index,
    treeSize: data.root.tree_size,
    proof: data.proof,
    rootHash: data.root.root_hash,
  }),
  "Root is signed by F.U.R": publicKey
    ? verifyRootSignature(data.root, data.root.signature, publicKey)
    : false,
};

for (const [label, passed] of Object.entries(checks)) {
  console.log(`${passed ? "PASS" : "FAIL"}  ${label}`);
}
console.log(`Batch ${data.root.batch_number}, issued ${data.root.issued_at}, root ${data.root.root_hash}`);
if (data.timestamp) {
  console.log(`Independent timestamp: ${data.timestamp.gen_time} from ${data.timestamp.tsa_url}`);
  console.log("To check it with OpenSSL: save token_base64 decoded as root.tsr, then run");
  console.log(`  openssl ts -verify -digest ${data.timestamp.digest_hex} -in root.tsr -CAfile <TSA root certificate>`);
}
process.exit(Object.values(checks).every(Boolean) ? 0 : 1);
