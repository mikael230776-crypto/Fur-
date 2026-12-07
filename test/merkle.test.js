import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  EMPTY_TREE_HASH,
  buildBatch,
  canonicalJson,
  hashLeaf,
  hashNode,
  inclusionProof,
  merkleRoot,
  signRoot,
  verifyInclusion,
  verifyRootSignature,
} from "../api/merkle.js";

const sha = (hex) => createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");

// RFC 6962 / RFC 9162 reference leaves (used by Certificate Transparency test suites).
const RFC_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
const RFC_LEAF_HASHES = RFC_LEAVES.map((hex) => sha(`00${hex}`));
const RFC_ROOTS = {
  1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
};

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const PRIVATE_PEM = privateKey.export({ type: "pkcs8", format: "pem" });
const PUBLIC_PEM = publicKey.export({ type: "spki", format: "pem" });

test("roots match the RFC 6962 reference vectors for every size 1 to 8", () => {
  for (let size = 1; size <= 8; size += 1) {
    assert.equal(merkleRoot(RFC_LEAF_HASHES.slice(0, size)), RFC_ROOTS[size], `size ${size}`);
  }
});

test("empty tree hash is SHA-256 of nothing", () => {
  assert.equal(merkleRoot([]), EMPTY_TREE_HASH);
  assert.equal(EMPTY_TREE_HASH, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("every leaf in every tree size up to 33 has a proof that verifies", () => {
  const leaves = Array.from({ length: 33 }, (_, i) => hashLeaf({ n: i }));
  for (let size = 1; size <= leaves.length; size += 1) {
    const tree = leaves.slice(0, size);
    const rootHash = merkleRoot(tree);
    for (let index = 0; index < size; index += 1) {
      const proof = inclusionProof(tree, index);
      assert.ok(
        verifyInclusion({ leafHash: tree[index], leafIndex: index, treeSize: size, proof, rootHash }),
        `size ${size} index ${index}`
      );
    }
  }
});

test("a proof fails if the record, index, size, path or root is altered", () => {
  const tree = Array.from({ length: 7 }, (_, i) => hashLeaf({ n: i }));
  const rootHash = merkleRoot(tree);
  const proof = inclusionProof(tree, 3);
  const good = { leafHash: tree[3], leafIndex: 3, treeSize: 7, proof, rootHash };
  assert.ok(verifyInclusion(good));

  assert.equal(verifyInclusion({ ...good, leafHash: hashLeaf({ n: 99 }) }), false);
  assert.equal(verifyInclusion({ ...good, leafIndex: 2 }), false);
  // Tree size is also bound by the signed root; here it changes the path shape.
  const lastProof = inclusionProof(tree, 6);
  assert.ok(verifyInclusion({ leafHash: tree[6], leafIndex: 6, treeSize: 7, proof: lastProof, rootHash }));
  assert.equal(verifyInclusion({ leafHash: tree[6], leafIndex: 6, treeSize: 8, proof: lastProof, rootHash }), false);
  assert.equal(verifyInclusion({ ...good, proof: proof.slice(1) }), false);
  assert.equal(verifyInclusion({ ...good, proof: [...proof, tree[0]] }), false);
  assert.equal(verifyInclusion({ ...good, rootHash: tree[0] }), false);
  assert.equal(verifyInclusion({ ...good, proof: ["not-a-hash"] }), false);
  assert.equal(verifyInclusion({ ...good, leafIndex: 7 }), false);
});

test("leaf and node hashes are domain-separated", () => {
  const a = hashLeaf({ n: 1 });
  const b = hashLeaf({ n: 2 });
  const node = hashNode(a, b);
  // An inner node can't be replayed as a two-leaf tree whose single leaf is its children.
  assert.notEqual(node, createHash("sha256").update(Buffer.from(a + b, "hex")).digest("hex"));
});

test("canonical JSON is key-order independent and rejects unsafe values", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [1, "x"], c: null } }), '{"a":{"c":null,"d":[1,"x"]},"b":1}');
  assert.equal(hashLeaf({ a: 1, b: 2 }), hashLeaf({ b: 2, a: 1 }));
  assert.equal(canonicalJson({ a: undefined, b: 1 }), '{"b":1}');
  assert.throws(() => canonicalJson({ a: Number.NaN }));
  assert.throws(() => canonicalJson({ a: () => 1 }));
});

test("signed roots verify, and any change to the statement breaks the signature", () => {
  const root = {
    batch_number: 2,
    tree_size: 5,
    root_hash: RFC_ROOTS[5],
    previous_root_hash: RFC_ROOTS[4],
    issued_at: "2026-12-07T02:00:00.000Z",
  };
  const signature = signRoot(root, PRIVATE_PEM);
  assert.ok(verifyRootSignature(root, signature, PUBLIC_PEM));
  assert.equal(verifyRootSignature({ ...root, tree_size: 6 }, signature, PUBLIC_PEM), false);
  assert.equal(verifyRootSignature({ ...root, previous_root_hash: null }, signature, PUBLIC_PEM), false);

  const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" });
  assert.equal(verifyRootSignature(root, signature, other), false);
});

test("non-Ed25519 signing keys are refused", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" });
  assert.throws(() => signRoot({ batch_number: 1, tree_size: 1, root_hash: RFC_ROOTS[1], issued_at: "x" }, rsa));
});

test("buildBatch produces leaves in order, a matching root and a valid signature", () => {
  const entries = [
    { source_table: "verification_records", source_id: 10, payload: { type: "verification_record", verification_id: "A" } },
    { source_table: "verification_records", source_id: 11, payload: { type: "verification_record", verification_id: "B" } },
    { source_table: "dpp_passport_history", source_id: "uuid-1", payload: { type: "dpp_passport_version", new_version: 1 } },
  ];
  const { root, leaves } = buildBatch(entries, {
    batchNumber: 1,
    previousRootHash: null,
    issuedAt: "2026-12-07T02:00:00.000Z",
    privateKeyPem: PRIVATE_PEM,
  });

  assert.deepEqual(leaves.map((l) => l.leaf_index), [0, 1, 2]);
  assert.equal(leaves[0].source_id, "10");
  assert.equal(root.tree_size, 3);
  assert.equal(root.root_hash, merkleRoot(leaves.map((l) => l.leaf_hash)));
  assert.ok(verifyRootSignature(root, root.signature, PUBLIC_PEM));
  assert.throws(() => buildBatch([], { batchNumber: 1, issuedAt: "x", privateKeyPem: PRIVATE_PEM }));
});
