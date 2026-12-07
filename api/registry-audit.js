import { hashLeaf, merkleRoot, verifyRootSignature } from "./merkle.js";
import { fetchBatchPayloads, fetchRecentRoots, readPem } from "./registry-store.js";

// Re-checks recent batches from scratch: every record still matches its
// anchored hash, the leaves still make the signed root, the signature is
// valid, and each root still points at the one before it.

export async function runAudit({ batches = 7, staleAfterHours = 26, pendingCount = 0, now = new Date() } = {}) {
  const publicKeyPem = readPem("REGISTRY_SIGNING_PUBLIC_KEY");
  const problems = [];
  // One extra root so the oldest checked batch can be linked to its predecessor.
  const roots = await fetchRecentRoots(batches + 1);
  const byNumber = new Map(roots.map((root) => [Number(root.batch_number), root]));

  for (const root of roots.slice(0, batches)) {
    const n = Number(root.batch_number);
    const leaves = await fetchBatchPayloads(n);

    if (leaves.length !== root.tree_size) {
      problems.push(`Batch ${n}: ${leaves.length} leaves stored, root says ${root.tree_size}`);
    }

    const changed = leaves.filter((leaf) => !leaf.payload || hashLeaf(leaf.payload) !== leaf.leaf_hash);
    for (const leaf of changed.slice(0, 20)) {
      problems.push(
        `Batch ${n}: ${leaf.source_table} ${leaf.source_id} ${leaf.payload ? "has changed" : "is missing"} since it was anchored`
      );
    }
    if (changed.length > 20) problems.push(`Batch ${n}: ${changed.length - 20} more changed records`);

    if (merkleRoot(leaves.map((leaf) => leaf.leaf_hash)) !== root.root_hash) {
      problems.push(`Batch ${n}: stored leaves no longer produce the signed root`);
    }

    if (!publicKeyPem) {
      problems.push("REGISTRY_SIGNING_PUBLIC_KEY is not set, so signatures cannot be checked");
    } else if (!verifyRootSignature(root, root.signature, publicKeyPem)) {
      problems.push(`Batch ${n}: root signature is not valid`);
    }

    const previous = byNumber.get(n - 1);
    if (n === 1 && root.previous_root_hash !== null) {
      problems.push("Batch 1 should not point to a previous root");
    } else if (previous && root.previous_root_hash !== previous.root_hash) {
      problems.push(`Batch ${n}: does not link to batch ${n - 1}`);
    }
  }

  const latest = roots[0];
  if (pendingCount > 0 && latest) {
    const ageHours = (now.getTime() - Date.parse(latest.issued_at)) / 3_600_000;
    if (ageHours > staleAfterHours) {
      problems.push(`No new batch for ${Math.floor(ageHours)} hours while ${pendingCount} records are waiting`);
    }
  }

  return {
    ok: problems.length === 0,
    checked_batches: Math.min(batches, roots.length),
    latest_batch: latest ? Number(latest.batch_number) : null,
    problems,
  };
}
