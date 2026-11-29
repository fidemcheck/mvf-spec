#!/usr/bin/env node
/**
 * What an integrator does before signing a payment, end to end against production.
 *
 *   node examples/integrator.mjs <merchant-domain> [--require-representation]
 *
 * 1. Pin Fidem's key set once (https://fidemcheck.com/.well-known/jwks.json).
 * 2. Fetch the signed claim for the merchant you are about to pay.
 * 3. Check authenticity (signature, kid, canonical bytes, claims, validity window).
 * 4. Check scope: the claim must be about THIS merchant domain.
 * 5. Route: identity_ok / escalate / block. Payee, amount and limits stay your own checks.
 *
 * No dependencies. Node >= 20.
 */
import { verifyAuthenticity, checkScope, consumerOutcome, MerchantIdentityError } from "../src/merchant-identity.mjs";

const ISSUER = "https://fidemcheck.com";

export async function decide(merchantDomain, { requireRepresentation = false, jwks, fetchImpl = fetch, now } = {}) {
  jwks ??= await (await fetchImpl(`${ISSUER}/.well-known/jwks.json`)).json();
  const r = await fetchImpl(`${ISSUER}/api/v1/merchant-identity-signal?domain=${encodeURIComponent(merchantDomain)}`);
  const body = await r.json();
  if (r.status === 404 || !body.jws) {
    // No claim is not a negative fact about the merchant: most shops are not verified yet.
    return { route: "escalate", why: "no claim on record: ask the person and show the facts" };
  }
  try {
    const { claims } = verifyAuthenticity(body.jws, { jwks, now });
    checkScope(claims, { merchantDomain });
    const route = consumerOutcome(claims, { requireRepresentation });
    return { route, decision: claims.decision, assurance: claims.assurance, entity: claims.entity, expires: claims.exp };
  } catch (e) {
    if (e instanceof MerchantIdentityError) return { route: "escalate", why: `claim rejected: ${e.code}` };
    throw e;
  }
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/").replace(/^\//, "")}` || process.argv[1]?.endsWith("integrator.mjs")) {
  const domain = process.argv[2];
  if (!domain) {
    console.error("usage: node examples/integrator.mjs <merchant-domain> [--require-representation]");
    process.exit(2);
  }
  const out = await decide(domain, { requireRepresentation: process.argv.includes("--require-representation") });
  console.log(JSON.stringify({ domain, ...out }, null, 2));
}
