#!/usr/bin/env node
/**
 * The conformance gate for `com.fidemcheck.merchant_identity`: verifies the
 * COMMITTED vectors and regenerates nothing (envelope section 8).
 *
 *   node verify.mjs        exit 0 iff every assertion holds. No network, no clock.
 *
 * Layer 1, authenticity (verifier): typ, alg, pinned kid, Ed25519 signature,
 * RFC 8785 payload bytes, issuer and profile pins, claim structure, validity
 * window at the fixed verification time recorded in vectors.json.
 * Layer 2, scope (consumer): the claim's `domain` is the merchant in hand.
 * Then the non-normative outcome guidance, so the suite shows that a signed
 * negative routes to a person rather than to a block.
 *
 * The suite fails unless it observed a pass and every reject reason the profile
 * claims, so a green run shows the verifier discriminates, not just accepts.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAuthenticity, checkScope, consumerOutcome, MerchantIdentityError } from "./src/merchant-identity.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const read = (p) => JSON.parse(readFileSync(join(HERE, p), "utf8"));
const suite = read("vectors/vectors.json");
const jwks = read("vectors/test-jwks.json");
const NOW = Date.parse("2026-12-01T12:00:00Z") / 1000; // held here, not read from the suite, so drift fails loudly
const MERCHANT = "tienda.example";

let pass = 0, failed = 0;
const seen = new Set();
const ok = (c, label, extra = "") => { c ? pass++ : failed++; console.log(`${c ? "PASS" : "FAIL"}  ${label}${extra ? "  (" + extra + ")" : ""}`); };

ok(suite.verification_time === "2026-12-01T12:00:00Z", "suite records the fixed verification time");
ok(suite.presented_merchant_domain === MERCHANT, "suite records the presented merchant domain");

for (const [name, v] of Object.entries(suite.vectors)) {
  const want = v.expect.authenticity;
  let res = null, code = "valid";
  try { res = verifyAuthenticity(v.jws, { jwks, now: NOW }); }
  catch (e) { if (!(e instanceof MerchantIdentityError)) throw e; code = e.code; }
  ok(code === want, `${name} -> authenticity ${want}`, code);
  if (code === want) seen.add(code === "valid" ? "pass" : code);
  if (!res) continue;

  if (v.expect.scope) {
    let scope = "valid";
    try { checkScope(res.claims, { merchantDomain: MERCHANT }); } catch (e) { scope = e.code; }
    ok(scope === v.expect.scope, `${name} -> scope ${v.expect.scope}`, scope);
    if (scope === v.expect.scope && scope !== "valid") seen.add(scope);
    if (scope !== "valid") continue;
  }
  if (v.expect.outcome) {
    const o = consumerOutcome(res.claims);
    ok(o === v.expect.outcome, `${name} -> outcome ${v.expect.outcome} (non-normative)`, o);
  }
  if (v.expect.outcome_if_require_representation) {
    const o = consumerOutcome(res.claims, { requireRepresentation: true });
    ok(o === v.expect.outcome_if_require_representation, `${name} -> outcome with requireRepresentation ${v.expect.outcome_if_require_representation}`, o);
  }
}

// The valid vector must also be rejected for a different merchant, through the same API.
try { checkScope(verifyAuthenticity(suite.vectors.valid.jws, { jwks, now: NOW }).claims, { merchantDomain: "tienda-oficial.example" }); ok(false, "valid -> rejected for another merchant"); }
catch (e) { ok(e.code === "wrong_domain", "valid -> rejected for another merchant", e.code); }

const REQUIRED = ["pass", "expired", "invalid_signature", "unknown_kid", "invalid_claims", "non_canonical_payload", "wrong_domain"];
const missing = REQUIRED.filter((r) => !seen.has(r));
ok(missing.length === 0, "every pass/reject side was exercised", missing.join(",") || "all");

console.log(`\ncommitted-vector conformance: ${pass} pass, ${failed} fail`);
process.exit(failed === 0 ? 0 : 1);
