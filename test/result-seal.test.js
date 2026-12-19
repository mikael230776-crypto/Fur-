import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { hashLeaf, inclusionProof, merkleRoot } from "../api/merkle.js";

// Pull the browser-side Merkle check out of result.html and run it here, so the
// page and the server can never disagree about what a valid proof is.
const html = fs.readFileSync(new URL("../result.html", import.meta.url), "utf8");
const start = html.indexOf("function hexToBytes");
const end = html.indexOf("function el(");
assert.ok(start > 0 && end > start, "browser Merkle check not found in result.html");
const context = vm.createContext({ crypto: globalThis.crypto, Uint8Array, Array, Number, Math });
vm.runInContext(`${html.slice(start, end)}; globalThis.verifyInclusionHex = verifyInclusionHex;`, context);
const verifyInclusionHex = context.verifyInclusionHex;

const leaves = (n) => Array.from({ length: n }, (_, i) => hashLeaf({ type: "verification_record", n: i }));

test("result page accepts every valid inclusion proof the server builds", async () => {
  for (let size = 1; size <= 17; size++) {
    const hashes = leaves(size);
    const root = merkleRoot(hashes);
    for (let index = 0; index < size; index++) {
      const proof = inclusionProof(hashes, index);
      assert.equal(await verifyInclusionHex(hashes[index], index, size, proof, root), true, `size ${size}, leaf ${index}`);
    }
  }
});

test("result page rejects a changed record, a wrong position or a wrong root", async () => {
  const hashes = leaves(5);
  const root = merkleRoot(hashes);
  const proof = inclusionProof(hashes, 2);
  const otherLeaf = hashLeaf({ type: "verification_record", n: 2, status: "REVOKED" });
  assert.equal(await verifyInclusionHex(otherLeaf, 2, 5, proof, root), false);
  assert.equal(await verifyInclusionHex(hashes[2], 3, 5, proof, root), false);
  assert.equal(await verifyInclusionHex(hashes[2], 2, 5, proof, "0".repeat(64)), false);
  assert.equal(await verifyInclusionHex(hashes[2], 2, 5, proof.slice(1), root), false);
  assert.equal(await verifyInclusionHex("not-a-hash", 2, 5, proof, root), false);
});

test("result page shows the seal only from same-origin data and links the public copy", () => {
  assert.match(html, /fetch\('\/api\/registry-proof\?verificationId='/);
  assert.match(html, /blob\/registry-roots\/'/);
  assert.doesNotMatch(html, /innerHTML\s*=/, "seal text must be set with textContent, not innerHTML");
});
