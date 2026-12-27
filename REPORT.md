# Provenance API — Build & Verification Report
Copyright © 2026 Devin B. Royal. All Rights Reserved.

Date: 2026-12-12 · Live: https://provenance-api.java1kind.xyz/ · Worker: `j1k-provenance-api` · Spend: $0

## Audit basis
See AUDIT.md. Evidence found: registry/memory records of limited local verification
(13/13 reported, hardening outstanding), initiative in development, plus marketing
post drafts. No source code/tests/docs found in workspace; the 13/13 could not be
re-run. Site/README state this truthfully; no finished/production claim.

## What was built
Tenant provenance ledger (template-extended, unique hash-chain block hero artwork,
black/gold/silver + red accent):
- Register/login/logout (PBKDF2, hashed session tokens, HttpOnly Secure
  SameSite=Lax cookie, CSRF on mutations, login throttling).
- Append artifact name + content (≤20,000 chars) or SHA-256 hash + note.
  Real WebCrypto SHA-256: content hash, prev-hash linkage (genesis = 64 zeros),
  `recordHash = SHA-256("provenance-api/v1\nseq\nprevHash\ncontentHash\nname\ncreatedAt\nnote")`.
- `GET /api/verify` recomputes content hashes (where stored), links, and record
  hashes; reports intact or first broken seq + reason.
- `GET /api/export` JSON download; `POST /api/verify-import` verifies a pasted
  export without saving (tamper detection).
- Ledger/history/audit views; every query scoped by `user_id`.
- API also: `/health`, `/api/me`, `/api/records` (GET + POST alias), `/api/ledger`, `/api/audit`.

## Storage deviation (documented)
SPEC deploy (`deploy_platform.py`) creates dedicated D1 `j1k-provenance-api`; creation
failed: Cloudflare error 7406, account free-tier limit of 10 D1 databases reached
(10 existing, incl. fleet/waiverdesk/acquisition DBs). Per orchestrator update, this
platform shares existing D1 `j1k-ai-bridge`
(58d33597-3961-4ebb-9952-b5b03ff490b4) with ALL tables prefixed `provenance_api_`
(users/sessions/records/audit_log + indexes), deployed manually via
`deploy_shared_d1.py` (schema init + worker upload with DB binding + route/DNS).
No D1 was deleted. Route `provenance-api.java1kind.xyz/*`, proxied AAAA DNS;
see `deploy-state.json`. Note: an earlier same-day Durable-Object deploy attempt of
this worker was superseded and its class deleted via migration; no client data was in it.

## Tests (local)
`node tests.mjs` — 12/12 pass: SHA-256 known vectors, validation edge/error,
genesis + prev-hash linkage, intact/empty verify, tamper detection (altered content,
altered metadata, deleted entry, fully rewritten entry breaking next link),
hash-only entry, cross-tenant splice rejection, PBKDF2 hashing.

## Live verification (2026-12-12, curl journey)
- `GET /health` 200 `{status:ok, service:provenance-api}`; home 200 with title,
  hardening-outstanding status, footer copyright, contact.
  (Plain python-urllib UA initially got Cloudflare 403 error 1010 bot check;
  browser UA / curl passes — not a site outage.)
- Fresh client registered; error cases handled: missing content/hash → 400,
  invalid hash → 400.
- Append #1 `release-1.0.tar` (content) → seq 1, prevHash genesis,
  contentHash a624bea9… (matches independent SHA-256), recordHash f6086c2b….
- Append #2 `external-dataset` (hash-only) → seq 2, prevHash = entry 1 recordHash,
  recordHash af9624d7….
- `GET /api/verify` → intact, checked 2. Export → 2 entries, verification intact.
- Tampered export (content forged) → verify-import intact=false, brokenAt=1,
  "Content hash mismatch"; clean export → intact.
- Logout → ledger 401; login again → both entries persist; audit trail shows
  register/append/verify/export/import_verify/logout/login.
- Second fresh tenant → ledger [], records 0, verify checked 0 (isolation).
- Test accounts: prov-test-4dc72108@example.com, prov-test2-4dc72108@example.com
  (plus two earlier probe accounts from verification retries).

## Limitations
In-development initiative; hardening outstanding. Hash chaining detects later
alteration, not original truthfulness/authorship/completeness. Pasted content is
stored for re-verification (hash-only mode avoids storage but cannot re-verify
content). No external timestamp authority/signing/blockchain anchoring.
Shared-D1 storage (prefixed tables) until a dedicated database is available.
Ledger read cap 1,000 entries; content cap 20,000 chars.

## Package
ZIP: `~/workspace/functional-platforms-20261212/zips/provenance-api.zip`
(worker.js, tests.mjs, README.md, start.sh, wrangler.toml, deploy-state.json,
AUDIT.md, REPORT.md, deploy_shared_d1.py). SHA-256 recorded in the delivery report
and alongside the ZIP build output.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
