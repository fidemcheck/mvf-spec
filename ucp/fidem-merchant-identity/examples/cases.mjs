#!/usr/bin/env node
/**
 * The cases an integrator has to handle, reproducible by anyone:
 *
 *   node examples/cases.mjs
 *
 * Production (live claims from https://fidemcheck.com, Fidem's published key):
 *   A. Fidem's fictitious demo shop             -> block (never pay a fictitious shop)
 *   B. A domain with no claim on record         -> escalate (absence is not fraud: ask the person)
 *   C. A genuine claim copied to a look-alike   -> rejected as wrong_domain -> escalate
 *
 * Conformance vectors (fixture key, fixed clock 2026-12-01T12:00:00Z):
 *   D. Identity established, representation proven      -> identity_ok
 *   E. Identity established, representation pending    -> identity_ok, or escalate if your policy requires representation
 *   F. Expired claim                                    -> rejected as expired -> escalate
 *
 * In every case that ends in identity_ok you still check amount, limits and the payee
 * yourself: the claim says who operates the domain, not who may receive the money.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAuthenticity, checkScope, consumerOutcome, MerchantIdentityError } from "../src/merchant-identity.mjs";
import { decide } from "./integrator.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(HERE, "..", "vectors", "vectors.json"), "utf8"));
const fixtureJwks = JSON.parse(readFileSync(join(HERE, "..", "vectors", "test-jwks.json"), "utf8"));
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0) / 1000;

function route(jws, { jwks, now, merchantDomain, requireRepresentation = false }) {
  try {
    const { claims } = verifyAuthenticity(jws, { jwks, now });
    checkScope(claims, { merchantDomain });
    return { route: consumerOutcome(claims, { requireRepresentation }), decision: claims.decision, assurance: claims.assurance };
  } catch (e) {
    if (e instanceof MerchantIdentityError) return { route: "escalate", rejected: e.code };
    throw e;
  }
}

const out = [];
const jwks = await (await fetch("https://fidemcheck.com/.well-known/jwks.json")).json();

out.push(["A. fictitious demo shop (production)", await decide("tienda-demo.fidemcheck.com", { jwks })]);
out.push(["B. no claim on record (production)", await decide("shop-without-claim.example", { jwks })]);
const demo = await (await fetch("https://fidemcheck.com/api/v1/merchant-identity-signal?domain=tienda-demo.fidemcheck.com")).json();
out.push(["C. genuine claim copied to tienda-dem0.example (production)", route(demo.jws, { jwks, merchantDomain: "tienda-dem0.example" })]);

const v = (name, opts = {}) => route(vectors.vectors?.[name]?.jws ?? vectors[name].jws, { jwks: fixtureJwks, now: NOW, merchantDomain: "tienda.example", ...opts });
out.push(["D. verified, representation proven (vector)", v("valid")]);
out.push(["E. verified, representation pending (vector)", v("representation-not-proven")]);
out.push(["E'. same, policy requires representation (vector)", v("representation-not-proven", { requireRepresentation: true })]);
out.push(["F. expired claim (vector)", v("expired")]);

for (const [name, r] of out) console.log(`${name}\n  ${JSON.stringify(r)}`);
