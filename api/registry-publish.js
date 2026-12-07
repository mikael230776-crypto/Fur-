// Publishes each signed root to F.U.R's public GitHub repo, as
// registry-roots/batch-000001.json. That gives every root a public, dated copy
// outside F.U.R's own database, with Git history showing when it appeared.
// Off unless REGISTRY_GITHUB_TOKEN is set (a fine-grained token limited to the
// one repo, with Contents: read and write).

export function githubPublishEnabled() {
  return Boolean(String(process.env.REGISTRY_GITHUB_TOKEN || "").trim());
}

export function rootFilePath(batchNumber) {
  return `registry-roots/batch-${String(batchNumber).padStart(6, "0")}.json`;
}

export function rootFileContent(root, timestamp = null) {
  return `${JSON.stringify(
    {
      issuer: "F.U.R Registry",
      algorithm: root.algorithm ?? "sha256-rfc9162",
      signature_algorithm: "ed25519",
      batch_number: root.batch_number,
      tree_size: root.tree_size,
      root_hash: root.root_hash,
      previous_root_hash: root.previous_root_hash ?? null,
      issued_at: root.issued_at,
      signature: root.signature,
      public_key_id: root.public_key_id,
      timestamp: timestamp
        ? { tsa_url: timestamp.tsa_url, gen_time: timestamp.gen_time, token_base64: timestamp.token_base64 }
        : null,
    },
    null,
    2
  )}\n`;
}

export async function publishRootToGitHub(root, timestamp = null, { fetchImpl = fetch } = {}) {
  const token = String(process.env.REGISTRY_GITHUB_TOKEN || "").trim();
  const repo = String(process.env.REGISTRY_GITHUB_REPO || "mikael230776-crypto/fur-").trim();
  const branch = String(process.env.REGISTRY_GITHUB_BRANCH || "main").trim();
  if (!token) throw new Error("GitHub publishing is not configured");
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error("REGISTRY_GITHUB_REPO is not valid");

  const path = rootFilePath(root.batch_number);
  const response = await fetchImpl(`https://api.github.com/repos/${repo}/contents/${path}`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "fur-registry",
    },
    body: JSON.stringify({
      message: `Registry root: batch ${root.batch_number} (${root.tree_size} records)`,
      content: Buffer.from(rootFileContent(root, timestamp), "utf8").toString("base64"),
      branch,
    }),
  });

  // 422 means the file already exists: roots are never overwritten.
  if (response.status === 422) return { path, alreadyPublished: true };
  if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
  const body = await response.json();
  return { path, alreadyPublished: false, commit: body?.commit?.sha ?? null };
}
