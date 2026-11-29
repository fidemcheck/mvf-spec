#!/usr/bin/env node
/**
 * Generates the committed conformance vectors for the draft
 * `com.fidemcheck.merchant_identity` signal, and self-validates them.
 *
 *   node scripts/generate-vectors.mjs
 *
 * Uses a THROWAWAY fixture key pair created on every run. The private key is
 * never written to disk; only its public half lands in vectors/test-jwks.json.
 * It is not, and never will be, a Fidem production key. Production keys live in
 * Fidem's signing service and are published at
 * https://fidemcheck.com/.well-known/jwks.json.
 *
 * Section 8 of the envelope: this generator proves only that it is consistent
 * with itself. The gate is verify.mjs, which reads the committed bytes and
 * regenerates nothing.
 */
import { generateKeyPairSync, sign as edSign, randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { jcs, TYP, ISSUER, PROFILE, SIGNAL, verifyAuthenticity, checkScope } from "../src/merchant-identity.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "vectors");
mkdirSync(OUT, { recursive: true });

// Fixed verification instant for every vector: 2026-12-01T12:00:00Z.
export const NOW = Date.UTC(2026, 11, 1, 12, 0, 0) / 1000;
const ISO = (s) => new Date(s * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

const fixture = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { privateKey, x: publicKey.export({ format: "jwk" }).x };
};
const active = fixture();
const rotated = fixture();
const ACTIVE_KID = "fixture-ed25519-not-for-production";
const ROTATED_KID = "fixture-ed25519-rotated-not-published";
const testJwks = { keys: [{ kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid: ACTIVE_KID, x: active.x }] };

const b64u = (s) => Buffer.from(s).toString("base64url");
function sign(claims, { key = active.privateKey, kid = ACTIVE_KID, payloadBytes, header, headerBytes } = {}) {
  const h64 = b64u(headerBytes ?? jcs(header ?? { alg: "EdDSA", kid, typ: TYP }));
  const p64 = b64u(payloadBytes ?? jcs(claims));
  const sig = edSign(null, Buffer.from(`${h64}.${p64}`, "ascii"), key);
  return `${h64}.${p64}.${sig.toString("base64url")}`;
}

const DOMAIN = "tienda.example";
const iat = NOW - 3600;
function base(over = {}) {
  const t = ISO(iat - 600);
  return {
    iss: ISSUER,
    sub: `domain:${DOMAIN}`,
    iat, nbf: iat, exp: iat + 86400,
    jti: "mi-0001-valid",
    profile: PROFILE,
    domain: DOMAIN,
    decision: "verified",
    identity_verified: true,
    assurance: "representation_proven",
    representation_proven: true,
    entity: {
      kind: "company",
      name: "Tienda Ejemplo, S.L.",
      country: "ES",
      identifier: { scheme: "EU-VAT", value: "ESB00000000" },
      register: "VIES, European Commission",
    },
    evidence: {
      domain_control: { method: "dns-txt", checked_at: t },
      register_match: { method: "register-lookup", source: "VIES, European Commission", checked_at: t, result: "match" },
      representation: { method: "representative-certificate", checked_at: t },
    },
    mvf: { url: `https://${DOMAIN}/.well-known/merchant-verification.json`, sha256: "0".repeat(64) },
    checked_at: t,
    ...over,
  };
}

const vectors = {};
const add = (name, jws, expect, note) => { vectors[name] = { jws, expect, ...(note ? { note } : {}) }; };

add("valid", sign(base()), { authenticity: "valid", scope: "valid", outcome: "identity_ok" });

add("expired", sign(base({ jti: "mi-0002-expired", iat: NOW - 90000, nbf: NOW - 90000, exp: NOW - 3600 })),
  { authenticity: "expired" });

const v = vectors.valid.jws.split(".");
const sigBytes = Buffer.from(v[2], "base64url"); sigBytes[0] ^= 0x01;
add("bad-signature", [v[0], v[1], sigBytes.toString("base64url")].join("."), { authenticity: "invalid_signature" },
  "One bit flipped in the decoded signature bytes, not in the base64url text (see fidacy-risk for why).");

const tampered = base({ jti: "mi-0001-valid" });
tampered.entity = { ...tampered.entity, identifier: { scheme: "EU-VAT", value: "ESB99999999" } };
add("tampered-payload", [v[0], b64u(jcs(tampered)), v[2]].join("."), { authenticity: "invalid_signature" },
  "The valid vector's signature over a payload whose company identifier was swapped: a copied identity does not verify.");

add("rotated-key", sign(base({ jti: "mi-0005-rotated" }), { key: rotated.privateKey, kid: ROTATED_KID }),
  { authenticity: "unknown_kid" });

add("wrong-domain", sign(base({ jti: "mi-0006-other", sub: "domain:tienda-oficial.example", domain: "tienda-oficial.example",
  mvf: { url: "https://tienda-oficial.example/.well-known/merchant-verification.json", sha256: "0".repeat(64) } })),
  { authenticity: "valid", scope: "wrong_domain" },
  "NOT A HOLE: an authentic claim about a different domain. A look-alike shop can copy a genuine claim; the consumer MUST compare `domain` with the merchant it is about to pay.");

const missing = base({ jti: "mi-0007-missing" }); delete missing.entity;
add("missing-field", sign(missing), { authenticity: "invalid_claims" }, "Correctly signed, but `entity` is absent.");

add("representation-not-proven", sign(base({
  jti: "mi-0008-transition", assurance: "register_matched", representation_proven: false,
  evidence: { ...base().evidence, representation: null },
})), { authenticity: "valid", scope: "valid", outcome: "identity_ok", outcome_if_require_representation: "escalate" },
  "Domain control and register match, proof of representation still pending (allowed for company files issued before 2027-01-01). Authentic; a consumer whose policy requires representation escalates.");

add("not-verified", sign(base({
  jti: "mi-0009-none", decision: "not_verified", identity_verified: false, assurance: "none", representation_proven: false,
  entity: null, evidence: { domain_control: null, register_match: null, representation: null }, mvf: null,
})), { authenticity: "valid", scope: "valid", outcome: "escalate" },
  "A signed negative: Fidem holds no verified identity for this domain at checked_at. It is not a fraud signal; the consumer asks the person.");

const canonical = jcs(base({ jti: "mi-0010-noncanon" }));
const spaced = JSON.stringify(JSON.parse(canonical), null, 1);
add("non-canonical-payload", sign(null, { payloadBytes: spaced }), { authenticity: "non_canonical_payload" },
  "Signature is genuine over pretty-printed JSON. The profile requires RFC 8785 bytes so equal claims are equal bytes.");

// Each structural or header rule gets its own committed vector, so removing the rule from the verifier turns the gate red.
// `reason` pins which rule fired: a vector that fails for some other reason does not count.
add("null-entity-with-assurance", sign(base({
  jti: "mi-0011-nullentity", decision: "domain_proven", identity_verified: false, assurance: "domain_controlled",
  representation_proven: false, entity: null,
  evidence: { ...base().evidence, register_match: null, representation: null },
})), { authenticity: "invalid_claims", reason: "entity can only be null when assurance is none" },
  "Claims an assurance level but names nobody.");

add("entity-without-assurance", sign(base({
  jti: "mi-0012-noassurance", decision: "not_verified", identity_verified: false, assurance: "none", representation_proven: false,
  evidence: { domain_control: null, register_match: null, representation: null }, mvf: null,
})), { authenticity: "invalid_claims", reason: "assurance none requires entity null" },
  "A complete, verified-looking company with assurance none: structurally inconsistent, so it does not verify.");

add("fictitious-demo", sign(base({
  jti: "mi-0013-demo", decision: "fictitious_demo", identity_verified: false, assurance: "none", representation_proven: false,
  entity: null, evidence: { domain_control: null, register_match: null, representation: null },
})), { authenticity: "valid", scope: "valid", outcome: "block" },
  "The decision production returns today for Fidem's fictitious demo shop (production-demo.json holds the live bytes). Authentic, and it must never pay.");

add("not-yet-valid", sign(base({ jti: "mi-0014-future", iat: NOW + 600, nbf: NOW + 600, exp: NOW + 4200 })),
  { authenticity: "not_yet_valid" });

add("extra-header-member", sign(base({ jti: "mi-0015-jku" }), { header: { alg: "EdDSA", jku: "https://keys.example/jwks.json", kid: ACTIVE_KID, typ: TYP } }),
  { authenticity: "malformed", reason: "exactly alg, kid, typ" },
  "A header member that could point the verifier at another key set.");

add("non-canonical-header", sign(base({ jti: "mi-0016-hdrorder" }), { headerBytes: `{"typ":"${TYP}","kid":"${ACTIVE_KID}","alg":"EdDSA"}` }),
  { authenticity: "malformed", reason: "not JCS", header_jcs: false },
  "Right three members, unsorted. The profile requires the protected header in RFC 8785 bytes too.");

add("wrong-typ", sign(base({ jti: "mi-0017-typ" }), { header: { alg: "EdDSA", kid: ACTIVE_KID, typ: "JWT" } }),
  { authenticity: "wrong_typ" });

add("unsupported-alg", sign(base({ jti: "mi-0018-alg" }), { header: { alg: "ES256", kid: ACTIVE_KID, typ: TYP } }),
  { authenticity: "unsupported_alg" }, "Signed with Ed25519 but labelled ES256: the alg pin rejects it before any key is used.");

// Self-validation (proves the generator, not the committed bytes).
let bad = 0;
for (const [name, { jws, expect }] of Object.entries(vectors)) {
  let got;
  try {
    const { claims } = verifyAuthenticity(jws, { jwks: testJwks, now: NOW });
    got = "valid";
    if (expect.scope) { try { checkScope(claims, { merchantDomain: DOMAIN }); } catch (e) { got = e.code; } }
  } catch (e) { got = e.code; }
  const want = expect.scope && expect.authenticity === "valid" ? expect.scope : expect.authenticity;
  if (got !== want) { bad++; console.log(`FAIL ${name}: got ${got}, want ${want}`); } else console.log(`ok   ${name} -> ${got}`);
}
if (bad) process.exit(1);

writeFileSync(join(OUT, "test-jwks.json"), JSON.stringify(testJwks, null, 2) + "\n");
writeFileSync(join(OUT, "vectors.json"), JSON.stringify({
  signal: SIGNAL,
  profile: PROFILE,
  claim_type: "merchant-identity",
  envelope: "compact JWS (RFC 7515), EdDSA (Ed25519), payload and protected header bytes RFC 8785 (JCS), protected header exactly {alg,kid,typ}",
  verification_time: ISO(NOW),
  presented_merchant_domain: DOMAIN,
  test_jwks: "test-jwks.json",
  fixture_note: "Throwaway fixture key, regenerated on every run, private half never stored. Not a production key.",
  generated_run: randomUUID(),
  vectors,
}, null, 2) + "\n");
console.log(`\nwrote ${Object.keys(vectors).length} vectors -> vectors/`);
