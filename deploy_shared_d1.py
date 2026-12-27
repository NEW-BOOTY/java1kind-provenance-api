#!/usr/bin/env python3
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""Deploy Provenance API Worker + shared D1 (prefixed tables) + route + DNS.

The SPEC deploy_platform.py creates a dedicated D1 `j1k-provenance-api`, but
the Cloudflare account free-tier limit (10 databases) was reached and creation
failed with error 7406. Per orchestrator update, this platform shares the
existing `j1k-ai-bridge` D1 with ALL tables prefixed `provenance_api_`.
No database is created or deleted. $0, free-tier resources.
"""
import importlib.util, json, os, sys, urllib.error, urllib.request, uuid
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response
ACCOUNT = "6fc16864377491da6e248d6c19c681ff"
ZONE = "1fc60ec25c4850ad588745094f049d09"
SHARED_DB_NAME = "j1k-ai-bridge"
SHARED_DB_ID = "58d33597-3961-4ebb-9952-b5b03ff490b4"
spec = importlib.util.spec_from_file_location(
    "cf_api", "/home/hatch/workspace/custom-connectors/custom.cloudflare/bin/cf_api.py")
cf = importlib.util.module_from_spec(spec); spec.loader.exec_module(cf)
SCHEMA = [
 "CREATE TABLE IF NOT EXISTS provenance_api_users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,name TEXT,salt TEXT NOT NULL,pass_hash TEXT NOT NULL,created_at TEXT NOT NULL)",
 "CREATE TABLE IF NOT EXISTS provenance_api_sessions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,token_hash TEXT UNIQUE NOT NULL,csrf TEXT NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL)",
 "CREATE TABLE IF NOT EXISTS provenance_api_records(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,title TEXT NOT NULL,input TEXT,result TEXT,created_at TEXT NOT NULL)",
 "CREATE TABLE IF NOT EXISTS provenance_api_audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,action TEXT NOT NULL,detail TEXT,created_at TEXT NOT NULL)",
 "CREATE INDEX IF NOT EXISTS idx_provenance_api_records_user ON provenance_api_records(user_id,id)",
 "CREATE INDEX IF NOT EXISTS idx_provenance_api_audit_user ON provenance_api_audit_log(user_id,id)",
]

def main():
    proj = os.path.dirname(os.path.abspath(__file__))
    slug, worker = "provenance-api", "j1k-provenance-api"
    host = f"{slug}.java1kind.xyz"
    for sql in SCHEMA:
        cf.call("POST", f"/accounts/{ACCOUNT}/d1/database/{SHARED_DB_ID}/query", {"sql": sql})
    code = open(os.path.join(proj, "worker.js"), "rb").read()
    boundary = "----j1k" + uuid.uuid4().hex
    meta = json.dumps({"main_module": "worker.js", "compatibility_date": "2024-11-01",
        "bindings": [{"type": "d1", "name": "DB", "id": SHARED_DB_ID},
                     {"type": "plain_text", "name": "PLATFORM", "text": slug}],
        # Removes the Durable Object class from an earlier same-day deploy attempt
        # of this same worker (no client data was stored in it).
        "migrations": {"old_tag": "v1", "new_tag": "v2", "deleted_classes": ["ProvenanceLedger"]}})
    body = b""
    for name, ctype, data, fname in [("metadata", "application/json", meta.encode(), None),
                                     ("worker.js", "application/javascript+module", code, "worker.js")]:
        body += f"--{boundary}\r\n".encode()
        disp = f'Content-Disposition: form-data; name="{name}"' + (f'; filename="{fname}"' if fname else "")
        body += (disp + f"\r\nContent-Type: {ctype}\r\n\r\n").encode() + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/workers/scripts/{worker}",
        data=body, method="PUT",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    add_surrogate_to_request(req, "custom.cloudflare", allowed_hosts=["api.cloudflare.com"])
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            up = read_json_response(resp)
    except urllib.error.HTTPError as e:
        print("WORKER UPLOAD FAILED", e.code, e.read().decode("utf-8", "replace")[:1500]); sys.exit(1)
    if not up.get("success"):
        print("WORKER UPLOAD FAILED", json.dumps(up)[:1500]); sys.exit(1)
    recs = cf.call("GET", f"/zones/{ZONE}/dns_records?name={host}")["result"]
    dns = recs[0] if recs else cf.call("POST", f"/zones/{ZONE}/dns_records",
        {"type": "AAAA", "name": slug, "content": "100::", "proxied": True, "ttl": 1})["result"]
    routes = cf.call("GET", f"/zones/{ZONE}/workers/routes")["result"]
    pattern = f"{host}/*"
    route = next((r for r in routes if r["pattern"] == pattern), None)
    if route:
        if route.get("script") != worker:
            route = cf.call("PUT", f"/zones/{ZONE}/workers/routes/{route['id']}",
                            {"pattern": pattern, "script": worker})["result"]
    else:
        route = cf.call("POST", f"/zones/{ZONE}/workers/routes",
                        {"pattern": pattern, "script": worker})["result"]
    state = {"slug": slug, "host": host, "url": f"https://{host}/", "worker": worker,
             "storage": "shared-d1-prefixed-tables",
             "d1_name": SHARED_DB_NAME, "d1_id": SHARED_DB_ID,
             "table_prefix": "provenance_api_",
             "d1_note": "Dedicated j1k-provenance-api creation blocked: account free-tier limit 10 databases (CF error 7406). Sharing j1k-ai-bridge with provenance_api_-prefixed tables per orchestrator update; no D1 deleted.",
             "route_id": route["id"], "pattern": pattern,
             "dns_id": dns["id"], "dns_type": dns["type"]}
    json.dump(state, open(os.path.join(proj, "deploy-state.json"), "w"), indent=2)
    print(json.dumps(state, indent=2))

if __name__ == "__main__":
    main()
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
