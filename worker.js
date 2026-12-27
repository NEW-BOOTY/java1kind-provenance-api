// Copyright © 2026 Devin B. Royal. All Rights Reserved.
// Provenance API — tenant provenance ledger with real SHA-256 hash chaining (WebCrypto).
// Status truthfully: initiative in development; limited local verification
// (13/13 reported in registry records, hardening outstanding). Not finished/production.
const CONFIG = {
  slug: "provenance-api", name: "Provenance API",
  tagline: "Record where an artifact came from as tamper-evident evidence — every entry hash-chained to the one before it, verifiable by recomputation.",
  status: "Functional client platform built 2026-12-12. The underlying Provenance API initiative is in development: registry records report limited local verification (13/13 tests reported) with hardening outstanding. This platform is not a finished or production-ready product and makes no compliance, certification, or legal-evidence claim.",
  limitations: "Hash chaining detects later alteration of stored entries; it does not prove the original content was truthful, who authored it beyond your account, or that no entry was omitted before submission. Content you paste is stored with your ledger entry so verification can recompute its hash — submit a SHA-256 hash instead if you do not want content stored (then content itself cannot be re-verified here). No external timestamp authority, signing keys, or blockchain anchoring.",
  workflowTitle: "Append a provenance record", inputLabel: "Artifact content",
  inputHelp: "Paste artifact content, or leave blank and supply its SHA-256 hash.",
  accent: "#d4a72c", variant: 7,
};
export const GENESIS_HASH = "0".repeat(64);
const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function sha256B64(s) { return b64(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
export async function sha256Hex(s) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(String(s)));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}
export async function hashPassword(pw, saltB64) {
  const salt = saltB64 ? unb64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return { salt: b64(salt.buffer), hash: b64(bits) };
}
// Validation/normalization for an append request. Throws Error on invalid input.
export function analyze(input) {
  const name = String(input?.name || input?.title || "").trim();
  const content = typeof input?.content === "string" ? input.content : (typeof input?.text === "string" ? input.text : "");
  const supplied = String(input?.contentHash || input?.hash || "").trim().toLowerCase();
  const note = String(input?.note || "").trim().slice(0, 500);
  if (name.length < 1 || name.length > 160) throw new Error("Artifact name is required (1-160 characters).");
  if (!content && !supplied) throw new Error("Missing artifact content or SHA-256 hash: provide one.");
  if (content.length > 20000) throw new Error("Content is too large (max 20000 characters); submit its SHA-256 hash instead.");
  if (supplied && !/^[0-9a-f]{64}$/.test(supplied)) throw new Error("Invalid SHA-256 hash: expected 64 lowercase hex characters.");
  return { name, content, suppliedHash: supplied || null, note };
}
// Canonical record-hash preimage. Field order is part of the format; changing it breaks old chains.
export function recordPreimage(e) {
  return ["provenance-api/v1", e.seq, e.prevHash, e.contentHash, e.name, e.createdAt, e.note || ""].join("\n");
}
export async function buildEntry({ seq, name, contentHash, prevHash, createdAt, note }) {
  const entry = { seq, name, contentHash, prevHash, createdAt, note: note || "" };
  entry.recordHash = await sha256Hex(recordPreimage(entry));
  return entry;
}
// Recompute a chain (entries in seq order). If an entry carries `content`,
// its content hash is also recomputed. Returns intact/broken with first break.
export async function verifyChain(entries) {
  if (!Array.isArray(entries)) throw new Error("Invalid entries: expected an array.");
  let prev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const seq = e.seq ?? (i + 1);
    if (seq !== i + 1) return { intact: false, checked: i, brokenAt: seq, reason: `Sequence gap: expected seq ${i + 1}, found ${seq}.` };
    if (e.prevHash !== prev) return { intact: false, checked: i, brokenAt: seq, reason: `Prev-hash linkage broken at seq ${seq}.` };
    if (typeof e.content === "string" && e.content.length) {
      const ch = await sha256Hex(e.content);
      if (ch !== e.contentHash) return { intact: false, checked: i, brokenAt: seq, reason: `Content hash mismatch at seq ${seq}: stored content was altered.` };
    }
    const expected = await sha256Hex(recordPreimage({ ...e, seq }));
    if (expected !== e.recordHash) return { intact: false, checked: i, brokenAt: seq, reason: `Record hash mismatch at seq ${seq}: entry fields were altered.` };
    prev = e.recordHash;
  }
  return { intact: true, checked: entries.length, brokenAt: null, reason: entries.length ? "Chain intact: every prev-hash link and record hash recomputes." : "Empty ledger: nothing to verify yet.", headHash: prev };
}
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const json = (o, status = 200, extra = {}) => new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra } });
function cookie(req, name) { const m = (req.headers.get("Cookie") || "").match(new RegExp(name + "=([^;]+)")); return m ? decodeURIComponent(m[1]) : null; }
async function audit(db, userId, action, detail) { try { await db.prepare("INSERT INTO provenance_api_audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)").bind(userId || null, action, String(detail || "").slice(0, 500), new Date().toISOString()).run(); } catch {} }
async function currentUser(req, db) {
  const tok = cookie(req, "session"); if (!tok) return null;
  const th = await sha256B64(tok);
  const row = await db.prepare("SELECT u.id,u.email,u.name,s.csrf FROM provenance_api_sessions s JOIN provenance_api_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(th, new Date().toISOString()).first();
  return row || null;
}
async function loadEntries(db, userId) {
  const r = await db.prepare("SELECT id,title,input,result,created_at FROM provenance_api_records WHERE user_id=? ORDER BY id ASC LIMIT 1000").bind(userId).all();
  return r.results.map(row => {
    let inp = {}, res = {};
    try { inp = JSON.parse(row.input || "{}"); } catch {}
    try { res = JSON.parse(row.result || "{}"); } catch {}
    return { id: row.id, seq: res.seq, name: res.name || row.title, content: inp.content || "", contentHash: res.contentHash, prevHash: res.prevHash, recordHash: res.recordHash, note: res.note || "", createdAt: res.createdAt || row.created_at, contentStored: !!inp.content };
  });
}
async function appendEntry(db, user, body) {
  const v = analyze(body);
  const contentHash = v.content ? await sha256Hex(v.content) : v.suppliedHash;
  if (v.content && v.suppliedHash && v.suppliedHash !== contentHash)
    throw new Error("Invalid hash: supplied SHA-256 does not match the supplied content.");
  const existing = await loadEntries(db, user.id);
  const prevHash = existing.length ? existing[existing.length - 1].recordHash : GENESIS_HASH;
  const createdAt = new Date().toISOString();
  const entry = await buildEntry({ seq: existing.length + 1, name: v.name, contentHash, prevHash, createdAt, note: v.note });
  const result = { summary: `Ledger #${entry.seq}: ${v.name}`, ...entry, contentStored: !!v.content,
    findings: [{ level: "info", title: "Hash-chained record created", detail: `recordHash ${entry.recordHash} links to prevHash ${prevHash}.` }] };
  const input = { name: v.name, content: v.content, contentHash, note: v.note };
  const r = await db.prepare("INSERT INTO provenance_api_records(user_id,title,input,result,created_at) VALUES(?,?,?,?,?)")
    .bind(user.id, result.summary.slice(0, 160), JSON.stringify(input).slice(0, 50000), JSON.stringify(result).slice(0, 100000), createdAt).run();
  await audit(db, user.id, "ledger_append", `#${entry.seq} ${v.name} ${entry.recordHash.slice(0, 12)}`);
  return { id: r.meta.last_row_id, result, entry: { ...entry, contentStored: !!v.content } };
}
function heroSvg() {
  // Original artwork: linked ledger blocks descending diagonally, hash ticks, red genesis seal.
  const blocks = Array.from({ length: 5 }, (_, i) => {
    const x = 70 + i * 138, y = 70 + i * 52;
    return `<g><rect x="${x}" y="${y}" width="118" height="74" rx="10" fill="#14130e" stroke="${i === 0 ? "#c0272d" : "#d4a72c"}" stroke-width="3"/>
    <text x="${x + 14}" y="${y + 30}" fill="#f5e7bd" font-family="monospace" font-size="15">#${i + 1} ${i === 0 ? "GENESIS" : "a" + (i * 7) + "f…"}</text>
    <line x1="${x + 14}" y1="${y + 46}" x2="${x + 104}" y2="${y + 46}" stroke="#8a8a94" stroke-width="3"/>
    <line x1="${x + 14}" y1="${y + 59}" x2="${x + 78}" y2="${y + 59}" stroke="#55555f" stroke-width="3"/></g>
    ${i < 4 ? `<path d="M${x + 118} ${y + 52} L${x + 138} ${y + 74}" stroke="#e8e8ec" stroke-width="4" marker-end="url(#arr)"/>` : ""}`;
  }).join("");
  return `<svg viewBox="0 0 800 420" role="img" aria-label="Provenance API hash-chained ledger artwork"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0a0a0c"/><stop offset=".6" stop-color="#1c1a14"/><stop offset="1" stop-color="#3a2f10"/></linearGradient><marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L7,3 L0,6" fill="none" stroke="#e8e8ec" stroke-width="1.6"/></marker></defs><rect width="800" height="420" fill="url(#g)"/>${blocks}<text x="48" y="392" fill="#c9c9d1" font-family="monospace" font-size="17">SHA-256 · prev-hash linkage · verify by recomputation</text></svg>`;
}
function page() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(CONFIG.name)} — JAVA1KIND™</title><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#08080a;color:#ececf1}
a{color:#e9c766}header{display:flex;justify-content:space-between;align-items:center;padding:18px 28px;border-bottom:1px solid #2b2718}
.brand{font-weight:800;letter-spacing:.04em}.brand span{color:${CONFIG.accent}}main{max-width:1120px;margin:auto;padding:28px}
.hero{display:grid;grid-template-columns:1.05fr .95fr;gap:28px;align-items:center}.hero svg{width:100%;height:auto;border:1px solid #3a331d;border-radius:18px}
h1{font-family:Georgia,serif;font-size:clamp(34px,5vw,58px);line-height:1.05;margin:.2em 0}.tag{font-size:20px;color:#cfcfd8;line-height:1.5}
.card{background:#121216;border:1px solid #2e2a1c;border-radius:16px;padding:22px;margin:18px 0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
input,textarea{width:100%;padding:12px;margin:7px 0 13px;background:#0b0b0e;color:#fff;border:1px solid #444;border-radius:9px;font-family:inherit}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:13px;word-break:break-all}
button{background:${CONFIG.accent};color:#111;border:0;padding:12px 18px;border-radius:9px;font-weight:750;cursor:pointer;margin:2px 2px 2px 0}button.secondary{background:#26262e;color:#fff;border:1px solid #555}
.badge{display:inline-block;border:1px solid #c0272d;color:#ffb3b8;border-radius:999px;padding:4px 10px;font-size:13px}
pre{white-space:pre-wrap;background:#0b0b0e;padding:14px;border-radius:10px;overflow:auto}.muted{color:#aaaab5}.err{color:#ff9aa2}.ok{color:#9fe8b1}
.entry{border-left:3px solid #d4a72c;padding:8px 14px;margin:12px 0;background:#0e0e11;border-radius:0 10px 10px 0}
footer{padding:28px;text-align:center;color:#999;border-top:1px solid #2b2718}@media(max-width:820px){.hero,.grid{grid-template-columns:1fr}}
</style></head><body>
<header><div class="brand">JAVA1KIND<span>™</span></div><nav><a href="#workspace">Ledger workspace</a> · <a href="mailto:Java1kind@programmer.net">Contact</a></nav></header>
<main>
<section class="hero"><div><span class="badge">In development — limited local verification</span><h1>${esc(CONFIG.name)}</h1><p class="tag">${esc(CONFIG.tagline)}</p>
<p>${esc(CONFIG.status)}</p><p class="muted"><strong>Limitations:</strong> ${esc(CONFIG.limitations)}</p>
<p><a href="#workspace"><button>Open your ledger</button></a></p></div><div>${heroSvg()}</div></section>
<section id="workspace" class="grid">
<div class="card"><h2>Account</h2><div id="who" class="muted">Not signed in. Your ledger is private to your account.</div>
<label>Name<input id="name" autocomplete="name"></label><label>Email<input id="email" type="email" autocomplete="email"></label>
<label>Password<input id="password" type="password" autocomplete="current-password"></label>
<button id="register">Create account</button> <button id="login" class="secondary">Sign in</button> <button id="logout" class="secondary">Sign out</button>
<p id="authmsg"></p></div>
<div class="card"><h2>${esc(CONFIG.workflowTitle)}</h2>
<label>Artifact name<input id="aname" placeholder="e.g. release-1.4.2.tar.gz, dataset v9, decision memo"></label>
<label>${esc(CONFIG.inputLabel)}<textarea id="content" rows="6" placeholder="${esc(CONFIG.inputHelp)}"></textarea></label>
<label>…or its SHA-256 hash (64 hex)<input id="chash" class="mono" placeholder="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"></label>
<label>Note (optional)<input id="note" placeholder="origin, build id, approver…"></label>
<button id="run">Append to my ledger</button><p id="runmsg"></p><pre id="result" class="mono">Your chained record will appear here.</pre></div>
</section>
<section class="card"><h2>Verify &amp; export</h2>
<p class="muted">Verification recomputes every content hash (where content was stored), prev-hash link, and record hash from genesis. Export downloads your full ledger as JSON.</p>
<button id="verify">Verify my chain</button> <button id="export" class="secondary">Export ledger JSON</button>
<p id="verifymsg"></p><pre id="verifyout" class="mono"></pre>
<label>Verify an exported ledger (paste JSON — checked, not saved)<textarea id="import" rows="5" class="mono" placeholder='{"entries":[…]}'></textarea></label>
<button id="verifyimport" class="secondary">Verify pasted export</button></section>
<section class="card"><h2>Your provenance ledger</h2><button id="refresh" class="secondary">Refresh ledger</button><div id="history" class="muted">Sign in to see your ledger.</div></section>
<section class="card"><h2>Audit trail</h2><div id="audit" class="muted">Sign in to see your audit trail.</div></section>
</main><footer>Copyright © 2026 Devin B. Royal. All Rights Reserved.<br>Support: <a href="mailto:Java1kind@programmer.net">Java1kind@programmer.net</a></footer>
<script>
let csrf=null;const $=id=>document.getElementById(id);
const escH=s=>String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;");
async function api(path,opts={}){opts.headers={...(opts.headers||{}),"Content-Type":"application/json"};if(csrf&&opts.method&&opts.method!=="GET")opts.headers["X-CSRF"]=csrf;const r=await fetch(path,opts);const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||("HTTP "+r.status));return d}
function msg(id,t,ok){$(id).textContent=t;$(id).className=ok?"ok":"err"}
async function me(){try{const d=await api("/api/me");csrf=d.csrf;$("who").textContent="Signed in as "+d.user.email;await refresh()}catch{csrf=null;$("who").textContent="Not signed in. Your ledger is private to your account."}}
async function auth(kind){try{const d=await api("/api/"+kind,{method:"POST",body:JSON.stringify({name:$("name").value,email:$("email").value,password:$("password").value})});csrf=d.csrf;msg("authmsg","Signed in as "+d.user.email,true);await me()}catch(e){msg("authmsg",e.message)}}
$("register").onclick=()=>auth("register");$("login").onclick=()=>auth("login");
$("logout").onclick=async()=>{try{await api("/api/logout",{method:"POST",body:"{}"});csrf=null;msg("authmsg","Signed out.",true);await me()}catch(e){msg("authmsg",e.message)}};
$("run").onclick=async()=>{try{const d=await api("/api/run",{method:"POST",body:JSON.stringify({name:$("aname").value,content:$("content").value,contentHash:$("chash").value,note:$("note").value})});$("result").textContent=JSON.stringify(d.entry,null,2);msg("runmsg","Appended as ledger #"+d.entry.seq+" and hash-chained.",true);await refresh()}catch(e){msg("runmsg",e.message)}};
$("verify").onclick=async()=>{try{const d=await api("/api/verify");$("verifyout").textContent=JSON.stringify(d,null,2);msg("verifymsg",d.intact?"Chain intact ("+d.checked+" entries).":"CHAIN BROKEN at seq "+d.brokenAt+": "+d.reason,d.intact)}catch(e){msg("verifymsg",e.message)}};
$("export").onclick=async()=>{try{const d=await api("/api/export");const blob=new Blob([JSON.stringify(d,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="provenance-ledger.json";a.click();msg("verifymsg","Exported "+d.entries.length+" entries.",true)}catch(e){msg("verifymsg",e.message)}};
$("verifyimport").onclick=async()=>{try{const parsed=JSON.parse($("import").value);const d=await api("/api/verify-import",{method:"POST",body:JSON.stringify({entries:parsed.entries||parsed})});$("verifyout").textContent=JSON.stringify(d,null,2);msg("verifymsg",d.intact?"Pasted export intact ("+d.checked+" entries).":"Pasted export BROKEN at seq "+d.brokenAt+": "+d.reason,d.intact)}catch(e){msg("verifymsg",e.message)}};
async function refresh(){try{const d=await api("/api/ledger");$("history").innerHTML=d.entries.length?d.entries.map(e=>'<div class="entry"><strong>#'+e.seq+" — "+escH(e.name)+'</strong> <span class="muted">'+escH(e.createdAt)+'</span><div class="mono">content&nbsp; '+escH(e.contentHash)+'<br>prev&nbsp;&nbsp;&nbsp;&nbsp; '+escH(e.prevHash)+'<br>record&nbsp;&nbsp; '+escH(e.recordHash)+(e.note?'<br>note&nbsp;&nbsp;&nbsp;&nbsp; '+escH(e.note):"")+"</div></div>").join(""):"No ledger entries yet — append your first artifact above.";
const a=await api("/api/audit");$("audit").innerHTML=a.events.map(e=>"<p>"+new Date(e.created_at).toLocaleString()+" — "+escH(e.action)+" "+escH(e.detail||"")+"</p>").join("")||"No events yet."}catch(e){$("history").textContent=e.message}}
$("refresh").onclick=refresh;me();
</script></body></html>`;
}
// Storage: shared D1 database j1k-ai-bridge (account free-tier limit of 10 D1
// databases reached; dedicated j1k-provenance-api creation failed with CF error
// 7406). ALL tables are prefixed provenance_api_ for isolation from other
// platforms sharing that database. Tenant isolation is by user_id per query.
async function handle(req, db) {
    const url = new URL(req.url);
    const sec = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY" };
    try {
      if (url.pathname === "/health") { await db.prepare("SELECT 1").first(); return json({ status: "ok", service: CONFIG.slug, platform: CONFIG.name, time: new Date().toISOString() }, 200, sec); }
      if (url.pathname === "/" && req.method === "GET") return new Response(page(), { headers: { "Content-Type": "text/html; charset=utf-8", ...sec } });
      if (!url.pathname.startsWith("/api/")) return json({ error: "Not found" }, 404, sec);
      let body = {}; if (req.method === "POST") { const t = await req.text(); if (t.length > 200000) return json({ error: "Request too large" }, 413, sec); body = t ? JSON.parse(t) : {}; }
      if (url.pathname === "/api/register" || url.pathname === "/api/login") {
        const email = String(body.email || "").trim().toLowerCase(), pw = String(body.password || "");
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || pw.length < 10) return json({ error: "Use a valid email and a password of at least 10 characters." }, 400, sec);
        let user;
        if (url.pathname.endsWith("register")) {
          const ex = await db.prepare("SELECT id FROM provenance_api_users WHERE email=?").bind(email).first();
          if (ex) return json({ error: "Account already exists. Sign in instead." }, 409, sec);
          const { salt, hash } = await hashPassword(pw);
          const r = await db.prepare("INSERT INTO provenance_api_users(email,name,salt,pass_hash,created_at) VALUES(?,?,?,?,?)").bind(email, String(body.name || "").slice(0, 120), salt, hash, new Date().toISOString()).run();
          user = { id: r.meta.last_row_id, email };
          await audit(db, user.id, "register", email);
        } else {
          const row = await db.prepare("SELECT * FROM provenance_api_users WHERE email=?").bind(email).first();
          const recent = row ? await db.prepare("SELECT COUNT(*) c FROM provenance_api_audit_log WHERE user_id=? AND action='login_failed' AND created_at>?").bind(row.id, new Date(Date.now() - 900000).toISOString()).first() : null;
          if (recent && recent.c >= 8) return json({ error: "Too many failed sign-ins. Try again in 15 minutes." }, 429, sec);
          const ok = row && (await hashPassword(pw, row.salt)).hash === row.pass_hash;
          if (!ok) { if (row) await audit(db, row.id, "login_failed", email); return json({ error: "Invalid email or password." }, 401, sec); }
          user = { id: row.id, email: row.email };
          await audit(db, user.id, "login", email);
        }
        const token = b64(crypto.getRandomValues(new Uint8Array(32)).buffer).replaceAll("+", "-").replaceAll("/", "_");
        const csrf = b64(crypto.getRandomValues(new Uint8Array(24)).buffer).replaceAll("+", "-").replaceAll("/", "_");
        await db.prepare("INSERT INTO provenance_api_sessions(user_id,token_hash,csrf,expires_at,created_at) VALUES(?,?,?,?,?)").bind(user.id, await sha256B64(token), csrf, new Date(Date.now() + 7 * 864e5).toISOString(), new Date().toISOString()).run();
        return json({ user, csrf }, 200, { ...sec, "Set-Cookie": `session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800` });
      }
      const user = await currentUser(req, db);
      if (!user) return json({ error: "Sign in required." }, 401, sec);
      if (req.method === "POST" && req.headers.get("X-CSRF") !== user.csrf) return json({ error: "CSRF check failed. Refresh and sign in again." }, 403, sec);
      if (url.pathname === "/api/me") return json({ user: { id: user.id, email: user.email, name: user.name }, csrf: user.csrf }, 200, sec);
      if (url.pathname === "/api/logout") { await db.prepare("DELETE FROM provenance_api_sessions WHERE token_hash=?").bind(await sha256B64(cookie(req, "session"))).run(); await audit(db, user.id, "logout", ""); return json({ ok: true }, 200, { ...sec, "Set-Cookie": "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" }); }
      if (url.pathname === "/api/records" && req.method === "GET") {
        const r = await db.prepare("SELECT id,title,input,result,created_at FROM provenance_api_records WHERE user_id=? ORDER BY id DESC LIMIT 50").bind(user.id).all();
        return json({ records: r.results }, 200, sec);
      }
      if ((url.pathname === "/api/run" || url.pathname === "/api/records") && req.method === "POST") {
        const out = await appendEntry(db, user, body);
        return json(out, 200, sec);
      }
      if (url.pathname === "/api/ledger" && req.method === "GET") {
        const entries = await loadEntries(db, user.id);
        return json({ entries: entries.map(({ content, ...e }) => e) }, 200, sec);
      }
      if (url.pathname === "/api/verify" && req.method === "GET") {
        const entries = await loadEntries(db, user.id);
        const v = await verifyChain(entries);
        await audit(db, user.id, "chain_verify", v.intact ? `intact ${v.checked}` : `broken at ${v.brokenAt}`);
        return json(v, 200, sec);
      }
      if (url.pathname === "/api/export" && req.method === "GET") {
        const entries = await loadEntries(db, user.id);
        const verification = await verifyChain(entries);
        await audit(db, user.id, "ledger_export", `${entries.length} entries`);
        return json({ format: "provenance-api/v1", exportedAt: new Date().toISOString(), tenant: user.email, verification, entries }, 200,
          { ...sec, "Content-Disposition": 'attachment; filename="provenance-ledger.json"' });
      }
      if (url.pathname === "/api/verify-import" && req.method === "POST") {
        const entries = Array.isArray(body.entries) ? body.entries : null;
        if (!entries) throw new Error("Invalid export: expected {entries:[...]}.");
        if (entries.length > 1000) throw new Error("Invalid export: too many entries (max 1000).");
        const v = await verifyChain(entries);
        await audit(db, user.id, "import_verify", v.intact ? `intact ${v.checked}` : `broken at ${v.brokenAt}`);
        return json(v, 200, sec);
      }
      if (url.pathname === "/api/audit") {
        const r = await db.prepare("SELECT action,detail,created_at FROM provenance_api_audit_log WHERE user_id=? ORDER BY id DESC LIMIT 50").bind(user.id).all();
        return json({ events: r.results }, 200, sec);
      }
      return json({ error: "Not found" }, 404, sec);
    } catch (e) {
      const status = /too short|invalid|required|missing|too large|expected/i.test(e.message) ? 400 : 500;
      return json({ error: status === 400 ? e.message : "Server error. Your saved work was not changed." }, status, sec);
    }
}
export default {
  async fetch(req, env) { return handle(req, env.DB); }
};
// Copyright © 2026 Devin B. Royal. All Rights Reserved.
