# F.U.R Registry: Merkle anchoring

Every day, every new verification record and passport version is hashed into a
Merkle tree. F.U.R signs the tree's root, and each root names the one before it.
Anyone can then check that a record is in a signed batch and has not changed
since, without trusting F.U.R or its database.

What it proves: a record has not been changed since it was anchored.
What it does not prove: that the record was correct when it was written. That
is the job of the NTAG 424 DNA tap-code check, which must be switched on first.

## Files

| File | Purpose |
|---|---|
| `api/merkle.js` | Tree, proofs and signing (RFC 9162 format, SHA-256, Ed25519) |
| `api/registry-store.js` | Supabase calls |
| `api/registry-anchor.js` | Daily job: builds, signs and stores the next batch |
| `api/registry-proof.js` | `GET /api/registry-proof?verificationId=…` or `?historyId=…` |
| `api/registry-roots.js` | `GET /api/registry-roots`: public list of signed roots and the public key |
| `supabase/migrations/20261207_create_registry_merkle_anchoring.sql` | Two append-only tables and four functions |
| `tools/registry-keygen.mjs` | Creates the signing key pair |
| `tools/verify-registry-proof.mjs` | Independent offline check of a proof |
| `test/merkle.test.js`, `test/registry-handlers.test.js` | Tests, including RFC 6962 reference vectors |

Hashed fields: verification ID, tag ID, status, product, brand and timestamps
for verification records; version, status, changed fields, role, approval time,
evidence reference and snapshot for passport versions. No names, IP addresses or
scan data are hashed. Raw scans are never anchored.

## Switching it on (in this order)

1. Merge these files. Nothing runs yet: anchoring is off by default. (Done when this pull request is merged.)
2. Apply both migrations in Supabase. (Done 7 December 2026.)
3. Signing key: created 7 December 2026 (key ID `fur-registry-05784656fb43a173`).
   The private key is stored only in Vercel. The public key is
   `registry-signing-public.pem` in this repo. `tools/registry-keygen.mjs` is
   kept for replacing the key later.
4. Vercel (`fur-main`) settings in place: `REGISTRY_SIGNING_PRIVATE_KEY`,
   `REGISTRY_SIGNING_PUBLIC_KEY`, `REGISTRY_SIGNING_KEY_ID`, `CRON_SECRET`.
5. Only after the NTAG 424 DNA tap check is live: set
   `ENABLE_REGISTRY_ANCHORING=true` and run `supabase/scheduled/registry_hourly_schedule.sql`.
   The job then runs hourly, with Vercel's daily run at 02:17 UTC as a backup.

## Checking a proof

```
curl -s "https://verify.furfreedomunityrespect.com/api/registry-proof?verificationId=VR-…" > proof.json
node tools/verify-registry-proof.mjs proof.json registry-signing-public.pem
```

All three lines must say PASS.

## Add-ons (in the same scheduled job)

Each run, after the batch is stored:

| Add-on | File | On when |
|---|---|---|
| Independent RFC 3161 timestamp of each root (DigiCert's free service by default) | `api/registry-timestamp.js` | Always, once anchoring is on. `REGISTRY_TIMESTAMPS=off` disables; `REGISTRY_TSA_URL` changes the service |
| Root published to GitHub as `registry-roots/batch-NNNNNN.json` | `api/registry-publish.js` | `REGISTRY_GITHUB_TOKEN` is set (fine-grained token, this repo only, Contents: read and write) |
| Audit of the last 7 batches: records unchanged, leaves make the root, signature valid, chain linked | `api/registry-audit.js` | Always, once anchoring is on |
| Alert on any failure or mismatch | `api/registry-alert.js` | `RESEND_API_KEY` + `ALERT_EMAIL_TO` (email), and/or `ALERT_WEBHOOK_URL` |
| Hourly running, free, via Supabase's scheduler | `supabase/scheduled/registry_hourly_schedule.sql` | Run once at switch-on; Vercel's daily job stays as a backup |
| Daily health check by Claude at 07:43 UK time | Claude scheduled task | Running |

`vercel.json` has an `ignoreCommand` so a commit that only adds root files
does not rebuild the site.

Checking a timestamp yourself: decode `timestamp.token_base64` from a proof
into `root.tsr`, then
`openssl ts -verify -digest <timestamp.digest_hex> -in root.tsr -CAfile <the TSA's root certificate>`.

## Not yet included

- A public "check a proof" page and paid proof certificates
