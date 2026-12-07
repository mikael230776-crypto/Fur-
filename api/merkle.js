import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";

// F.U.R Registry Merkle tree.
// Tree shape and proof format follow RFC 9162 (Certificate Transparency v2):
//   leaf hash  = SHA-256(0x00 || canonical record)
//   node hash  = SHA-256(0x01 || left || right)
// The 0x00 / 0x01 prefixes stop a leaf from ever being passed off as an
// inner node (second-preimage protection).

export const MERKLE_ALGORITHM = "sha256-rfc9162";
export const SIGNATURE_ALGORITHM = "ed25519";
export const EMPTY_TREE_HASH = sha256Hex(Buffer.alloc(0));

const HEX_32 = /^[0-9a-f]{64}$/;

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function assertHash(value, label) {
  if (typeof value !== "string" || !HEX_32.test(value)) {
    throw new TypeError(`${label} must be a 64-character lowercase hex SHA-256 hash`);
  }
}

// Canonical JSON: object keys sorted, no whitespace, no undefined values.
// The same record always produces the same bytes, so the same hash.
export function canonicalJson(value) {
  if (value === null) return "null";

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Canonical JSON cannot contain NaN or Infinity");
    }
    return JSON.stringify(value);
  }

  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(",")}]`;
  }

  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }

  throw new TypeError(`Canonical JSON cannot contain a ${typeof value}`);
}

export function hashLeaf(payload) {
  const bytes = Buffer.from(canonicalJson(payload), "utf8");
  return sha256Hex(Buffer.concat([Buffer.from([0x00]), bytes]));
}

export function hashNode(leftHex, rightHex) {
  assertHash(leftHex, "Left hash");
  assertHash(rightHex, "Right hash");
  return sha256Hex(
    Buffer.concat([Buffer.from([0x01]), Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")])
  );
}

function largestPowerOfTwoBelow(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

// Merkle Tree Hash over an ordered list of leaf hashes.
export function merkleRoot(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new TypeError("Leaf hashes must be an array");
  leafHashes.forEach((hash, index) => assertHash(hash, `Leaf hash ${index}`));
  return rootOf(leafHashes);
}

function rootOf(hashes) {
  if (hashes.length === 0) return EMPTY_TREE_HASH;
  if (hashes.length === 1) return hashes[0];
  const k = largestPowerOfTwoBelow(hashes.length);
  return hashNode(rootOf(hashes.slice(0, k)), rootOf(hashes.slice(k)));
}

// Inclusion proof (audit path) for the leaf at `index`.
export function inclusionProof(leafHashes, index) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0) {
    throw new RangeError("Cannot build a proof for an empty tree");
  }
  if (!Number.isInteger(index) || index < 0 || index >= leafHashes.length) {
    throw new RangeError("Leaf index is outside the tree");
  }
  leafHashes.forEach((hash, i) => assertHash(hash, `Leaf hash ${i}`));
  return pathOf(leafHashes, index);
}

function pathOf(hashes, index) {
  if (hashes.length === 1) return [];
  const k = largestPowerOfTwoBelow(hashes.length);
  if (index < k) {
    return [...pathOf(hashes.slice(0, k), index), rootOf(hashes.slice(k))];
  }
  return [...pathOf(hashes.slice(k), index - k), rootOf(hashes.slice(0, k))];
}

// RFC 9162 section 2.1.3.2. Anyone can run this without trusting F.U.R.
export function verifyInclusion({ leafHash, leafIndex, treeSize, proof, rootHash }) {
  try {
    assertHash(leafHash, "Leaf hash");
    assertHash(rootHash, "Root hash");
    if (!Array.isArray(proof)) return false;
    proof.forEach((hash, i) => assertHash(hash, `Proof hash ${i}`));
  } catch {
    return false;
  }
  if (!Number.isInteger(treeSize) || treeSize < 1) return false;
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) return false;

  let fn = leafIndex;
  let sn = treeSize - 1;
  let result = leafHash;

  for (const sibling of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      result = hashNode(sibling, result);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      result = hashNode(result, sibling);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  return sn === 0 && result === rootHash;
}

// The exact statement F.U.R signs for each batch. Chaining previous_root_hash
// means a past batch cannot be swapped out without breaking every later one.
export function rootStatement(root) {
  return {
    algorithm: MERKLE_ALGORITHM,
    batch_number: root.batch_number,
    tree_size: root.tree_size,
    root_hash: root.root_hash,
    previous_root_hash: root.previous_root_hash ?? null,
    issued_at: root.issued_at,
    issuer: "F.U.R Registry",
  };
}

export function signRoot(root, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("The registry signing key must be an Ed25519 private key");
  }
  const message = Buffer.from(canonicalJson(rootStatement(root)), "utf8");
  return sign(null, message, key).toString("base64");
}

export function verifyRootSignature(root, signatureBase64, publicKeyPem) {
  try {
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") return false;
    const message = Buffer.from(canonicalJson(rootStatement(root)), "utf8");
    return verify(null, message, key, Buffer.from(String(signatureBase64), "base64"));
  } catch {
    return false;
  }
}

// Builds a full batch from canonical payloads (as returned by the database).
export function buildBatch(entries, { batchNumber, previousRootHash, issuedAt, privateKeyPem }) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new RangeError("A batch needs at least one record");
  }

  const leaves = entries.map((entry, leafIndex) => ({
    source_table: entry.source_table,
    source_id: String(entry.source_id),
    leaf_index: leafIndex,
    leaf_hash: hashLeaf(entry.payload),
  }));

  const root = {
    batch_number: batchNumber,
    tree_size: leaves.length,
    root_hash: merkleRoot(leaves.map((leaf) => leaf.leaf_hash)),
    previous_root_hash: previousRootHash ?? null,
    issued_at: issuedAt,
  };

  return {
    root: { ...root, signature: signRoot(root, privateKeyPem), algorithm: MERKLE_ALGORITHM },
    leaves,
  };
}
