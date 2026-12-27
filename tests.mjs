// Copyright © 2026 Devin B. Royal. All Rights Reserved.
// Plain-node tests: node tests.mjs
import assert from "node:assert";
import { analyze, buildEntry, verifyChain, sha256Hex, hashPassword, GENESIS_HASH } from "./worker.js";

let n = 0; const ok = (name) => console.log(`ok ${++n} - ${name}`);

// Known SHA-256 vector
assert.equal(await sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
assert.equal(await sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
ok("sha256 known vectors");

// Validation
assert.throws(() => analyze({ content: "x" }), /name is required/);
assert.throws(() => analyze({ name: "a" }), /Missing/);
assert.throws(() => analyze({ name: "a", contentHash: "zz" }), /Invalid SHA-256/);
assert.throws(() => analyze({ name: "a", content: "x".repeat(20001) }), /too large/);
assert.equal(analyze({ name: " a ", content: "hello" }).name, "a");
ok("analyze validation incl. edge/error");

// Build a real 3-entry chain
async function makeChain() {
  const items = [
    { name: "build-1.tar", content: "binary-ish v1", note: "ci run 1" },
    { name: "dataset-v9", content: "rows,cols\n1,2", note: "" },
    { name: "decision-memo", content: "approved", note: "sign-off" },
  ];
  const entries = []; let prev = GENESIS_HASH;
  for (let i = 0; i < items.length; i++) {
    const e = await buildEntry({ seq: i + 1, name: items[i].name, contentHash: await sha256Hex(items[i].content),
      prevHash: prev, createdAt: `2026-12-12T00:00:0${i}.000Z`, note: items[i].note });
    entries.push({ ...e, content: items[i].content }); prev = e.recordHash;
  }
  return entries;
}
const chain = await makeChain();
assert.equal(chain[0].prevHash, GENESIS_HASH);
assert.equal(chain[1].prevHash, chain[0].recordHash);
assert.equal(chain[2].prevHash, chain[1].recordHash);
ok("prev-hash linkage from genesis");

let v = await verifyChain(chain);
assert.equal(v.intact, true); assert.equal(v.checked, 3); assert.equal(v.headHash, chain[2].recordHash);
ok("verify intact chain");

v = await verifyChain([]);
assert.equal(v.intact, true); assert.equal(v.checked, 0);
ok("verify empty ledger");

// Tamper 1: alter stored content
let t = structuredClone(chain); t[1].content = "rows,cols\n9,9";
v = await verifyChain(t);
assert.equal(v.intact, false); assert.equal(v.brokenAt, 2); assert.match(v.reason, /Content hash mismatch/);
ok("tamper detection: altered content");

// Tamper 2: alter a field (note) without recomputing record hash
t = structuredClone(chain); t[0].note = "forged";
v = await verifyChain(t);
assert.equal(v.intact, false); assert.equal(v.brokenAt, 1); assert.match(v.reason, /Record hash mismatch/);
ok("tamper detection: altered metadata");

// Tamper 3: reorder / delete middle entry
t = [chain[0], chain[2]];
v = await verifyChain(t);
assert.equal(v.intact, false);
ok("tamper detection: deleted entry breaks sequence/linkage");

// Tamper 4: rewrite entry 2 fully (recompute its hashes) — entry 3 link must break
t = structuredClone(chain);
const forged = await buildEntry({ seq: 2, name: "dataset-v9", contentHash: await sha256Hex("forged"),
  prevHash: chain[0].recordHash, createdAt: chain[1].createdAt, note: "" });
t[1] = { ...forged, content: "forged" };
v = await verifyChain(t);
assert.equal(v.intact, false); assert.equal(v.brokenAt, 3); assert.match(v.reason, /linkage broken/);
ok("tamper detection: rewritten entry breaks next link");

// Hash-only entry (no stored content) verifies by linkage/record hash
const hashOnly = await buildEntry({ seq: 1, name: "ext-artifact", contentHash: "a".repeat(64),
  prevHash: GENESIS_HASH, createdAt: "2026-12-12T01:00:00.000Z", note: "" });
v = await verifyChain([{ ...hashOnly, content: "" }]);
assert.equal(v.intact, true);
ok("hash-only entry verifies");

// Tenant isolation logic: chains are independent per tenant; tenant B's genesis
// chain must not verify against tenant A's head, and entries carry no cross-tenant link.
const b1 = await buildEntry({ seq: 1, name: "b-first", contentHash: await sha256Hex("b"),
  prevHash: GENESIS_HASH, createdAt: "2026-12-12T02:00:00.000Z", note: "" });
assert.notEqual(b1.recordHash, chain[0].recordHash);
v = await verifyChain([{ ...b1, content: "b" }, { ...chain[1] }]); // splicing A's entry into B's chain
assert.equal(v.intact, false);
ok("tenant isolation logic: cross-tenant splice rejected (queries also scoped by user_id)");

// Auth hashing: salted, deterministic with same salt, differs across salts/passwords
const h1 = await hashPassword("correct horse battery");
const h2 = await hashPassword("correct horse battery", h1.salt);
const h3 = await hashPassword("wrong password!!", h1.salt);
assert.equal(h1.hash, h2.hash); assert.notEqual(h1.hash, h3.hash);
const h4 = await hashPassword("correct horse battery");
assert.notEqual(h1.salt, h4.salt); assert.notEqual(h1.hash, h4.hash);
ok("PBKDF2 password hashing");

console.log(`\nAll ${n} tests passed.`);
// Copyright © 2026 Devin B. Royal. All Rights Reserved.
