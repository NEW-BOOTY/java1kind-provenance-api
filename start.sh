#!/usr/bin/env bash
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# No-Docker local run: Cloudflare Worker + local D1 via wrangler.
# Local tables use the same provenance_api_ prefix as production.
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -f .local-schema-done ]; then
  for sql in \
    "CREATE TABLE IF NOT EXISTS provenance_api_users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,name TEXT,salt TEXT NOT NULL,pass_hash TEXT NOT NULL,created_at TEXT NOT NULL)" \
    "CREATE TABLE IF NOT EXISTS provenance_api_sessions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,token_hash TEXT UNIQUE NOT NULL,csrf TEXT NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL)" \
    "CREATE TABLE IF NOT EXISTS provenance_api_records(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,title TEXT NOT NULL,input TEXT,result TEXT,created_at TEXT NOT NULL)" \
    "CREATE TABLE IF NOT EXISTS provenance_api_audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,action TEXT NOT NULL,detail TEXT,created_at TEXT NOT NULL)"; do
    npx wrangler d1 execute j1k-ai-bridge --local --command "$sql"
  done
  touch .local-schema-done
fi
exec npx wrangler dev
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
