# Provenance API

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.

## Proprietary source snapshot

This repository contains proprietary JAVA1KIND™ source code created by Devin B. Royal. Publication of this source does not grant a licence to use, copy, modify, distribute, or create derivative works, except where a separate licence file in this repository expressly grants those rights.

Repository visibility at publication: **public**.

### Included source components

- `.` — source component `functional-platforms-20261212/projects/provenance-api` (9 files)

Runtime state, credentials, private keys, environment files, dependency directories, databases, logs, backups, and generated build caches were excluded from this snapshot.

---

## Project README

# Provenance API — Functional Client Platform
Copyright © 2026 Devin B. Royal. All Rights Reserved.

Live: https://provenance-api.java1kind.xyz/ (Cloudflare Worker `j1k-provenance-api` + shared D1 `j1k-ai-bridge` with all tables prefixed `provenance_api_`; the account free-tier limit of 10 D1 databases was reached and dedicated `j1k-provenance-api` creation failed with CF error 7406 — see REPORT.md.)

## Status (truthful)
The Provenance API initiative is **in development**. Registry records report limited local
verification (13/13 tests reported) with hardening outstanding. It is not a finished or
production-ready product, and this platform makes no compliance, certification, or
legal-evidence claim. This client platform was built 2026-12-12 as a functional,
tenant-isolated implementation of the core ledger workflow.

## Core workflow (real)
1. Create an account / sign in (PBKDF2 password hashing, hashed session tokens,
   HttpOnly Secure SameSite=Lax cookie, CSRF header on mutations, login throttling).
2. Append a provenance record: artifact name + content (≤20,000 chars) **or** its
   SHA-256 hash (64 hex), plus an optional note. The system computes the content
   SHA-256 via WebCrypto, links the entry to the previous entry's record hash
   (genesis = 64 zeros), and computes
   `recordHash = SHA-256("provenance-api/v1\nseq\nprevHash\ncontentHash\nname\ncreatedAt\nnote")`.
3. **Verify chain** (`GET /api/verify`) recomputes every stored content hash,
   prev-hash link, and record hash from genesis and reports intact, or the first
   broken sequence with the reason.
4. **Export JSON** (`GET /api/export`) downloads the full ledger including
   verification result. **Verify a pasted export** (`POST /api/verify-import`)
   checks an export without saving it — tampering with any field, content, order,
   or deleting an entry is detected.
5. Ledger, history, and audit trail are scoped by `user_id` on every query;
   one tenant cannot see another tenant's entries.

## API
- `GET /health`
- `POST /api/register` · `POST /api/login` · `POST /api/logout` · `GET /api/me`
- `POST /api/run` (append; alias `POST /api/records`) `{name, content?, contentHash?, note?}`
- `GET /api/ledger` · `GET /api/records` · `GET /api/verify` · `GET /api/export`
- `POST /api/verify-import` `{entries:[...]}` · `GET /api/audit`

## Limitations
Hash chaining detects later alteration of stored entries; it does not prove the
original content was truthful, authorship beyond the account, or that nothing was
omitted before submission. Pasted content is stored with the entry so verification
can recompute its hash — submit only a hash if you do not want content stored
(content then cannot be re-verified here). No external timestamp authority,
signing keys, or blockchain anchoring. Ledger reads cap at 1,000 entries.

## Run locally (no Docker required)
```bash
node tests.mjs     # plain-node test suite (12 tests, incl. tamper detection)
./start.sh         # npx wrangler dev with local D1 (prefixed schema created)
```
Docker is optional and not required.

## Files
`worker.js` (single-module Worker + UI), `tests.mjs`, `wrangler.toml`, `start.sh`,
`AUDIT.md`, `REPORT.md`, `deploy-state.json` (no secrets).

Support: Java1kind@programmer.net

Copyright © 2026 Devin B. Royal. All Rights Reserved.

---

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.
