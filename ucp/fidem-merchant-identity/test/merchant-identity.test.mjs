// Unit tests for the reference verifier. Offline; `node --test test/`.
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { jcs, verifyAuthenticity, checkScope, consumerOutcome, checkClaims, TYP, ISSUER, PROFILE } from "../src/merchant-identity.mjs";

const NOW = Date.parse("2026-12-01T12:00:00Z") / 1000;
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const jwks = { keys: [{ kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid: "t1", x: publicKey.export({ format: "jwk" }).x }] };
const b64u = (s) => Buffer.from(s).toString("base64url");
const sign = (c, header = { alg: "EdDSA", kid: "t1", typ: TYP }) => {
  const h = b64u(jcs(header)), p = b64u(jcs(c));
  return `${h}.${p}.${edSign(null, Buffer.from(`${h}.${p}`), privateKey).toString("base64url")}`;
};
const t = "2026-12-01T10:00:00Z";
const claims = (o = {}) => ({
  iss: ISSUER, sub: "domain:shop.example", iat: NOW - 60, nbf: NOW - 60, exp: NOW + 3600, jti: "unit-0001", profile: PROFILE,
  domain: "shop.example", decision: "domain_proven", identity_verified: false, assurance: "domain_controlled", representation_proven: false,
  entity: { kind: "sole_trader", trade_name: "Shop", country: "ES", register: "AEAT census certificate, checked by CSV" },
  evidence: { domain_control: { method: "dns-txt", checked_at: t }, register_match: null, representation: null },
  checked_at: t, ...o,
});
const code = (fn) => { try { fn(); return "valid"; } catch (e) { return e.code; } };

test("jcs sorts keys and rejects floats", () => {
  assert.equal(jcs({ b: 1, a: [true, null, "x"] }), '{"a":[true,null,"x"],"b":1}');
  assert.throws(() => jcs({ a: 1.5 }));
});

test("a domain_proven sole trader verifies and is escalated, never identity_ok", () => {
  const { claims: c } = verifyAuthenticity(sign(claims()), { jwks, now: NOW });
  assert.equal(consumerOutcome(c), "escalate");
});

test("sole traders never carry name or tax id", () => {
  const c = claims({ entity: { kind: "sole_trader", trade_name: "Shop", country: "ES", register: "x", name: "Juan Pérez" } });
  assert.equal(code(() => verifyAuthenticity(sign(c), { jwks, now: NOW })), "invalid_claims");
});

test("identity_verified must track decision", () => {
  assert.equal(code(() => checkClaims(claims({ identity_verified: true }))), "invalid_claims");
});

test("verified requires register_matched or better", () => {
  assert.equal(code(() => checkClaims(claims({ decision: "verified", identity_verified: true }))), "invalid_claims");
});

test("lifetime is capped at 24 hours", () => {
  assert.equal(code(() => checkClaims(claims({ exp: NOW - 60 + 86401 }))), "invalid_claims");
});

test("header must be exactly alg, kid, typ", () => {
  assert.equal(code(() => verifyAuthenticity(sign(claims(), { alg: "EdDSA", kid: "t1", typ: TYP, jku: "https://evil.example" }), { jwks, now: NOW })), "malformed");
});

test("wrong typ and non-EdDSA alg are rejected", () => {
  assert.equal(code(() => verifyAuthenticity(sign(claims(), { alg: "EdDSA", kid: "t1", typ: "JWT" }), { jwks, now: NOW })), "wrong_typ");
  assert.equal(code(() => verifyAuthenticity(sign(claims(), { alg: "none", kid: "t1", typ: TYP }), { jwks, now: NOW })), "unsupported_alg");
});

test("not yet valid", () => {
  assert.equal(code(() => verifyAuthenticity(sign(claims({ iat: NOW + 600, nbf: NOW + 600, exp: NOW + 4000 })), { jwks, now: NOW })), "not_yet_valid");
});

test("scope comparison is case and trailing-dot insensitive, nothing else", () => {
  const { claims: c } = verifyAuthenticity(sign(claims()), { jwks, now: NOW });
  assert.equal(checkScope(c, { merchantDomain: "SHOP.example." }), true);
  assert.equal(code(() => checkScope(c, { merchantDomain: "shop.example.evil" })), "wrong_domain");
  assert.equal(code(() => checkScope(c, { merchantDomain: "www.shop.example" })), "wrong_domain");
});

test("fictitious_demo always blocks", () => {
  const c = claims({ decision: "fictitious_demo" });
  assert.equal(consumerOutcome(checkClaims(c)), "block");
});

test("entity and assurance none go together, in both directions", () => {
  const company = { kind: "company", name: "Shop, S.L.", country: "ES", identifier: { scheme: "ES-CIF", value: "B00000000" }, register: "VIES" };
  const none = { decision: "not_verified", assurance: "none", evidence: { domain_control: null, register_match: null, representation: null } };
  assert.equal(code(() => checkClaims(claims({ entity: null }))), "invalid_claims");
  assert.equal(code(() => checkClaims(claims({ ...none, entity: company }))), "invalid_claims");
  assert.equal(code(() => checkClaims(claims({ ...none, entity: null }))), "valid");
});

test("the protected header must be RFC 8785 bytes, not just the right members", () => {
  const p = b64u(jcs(claims()));
  for (const raw of [`{"typ":"${TYP}","kid":"t1","alg":"EdDSA"}`, `{"alg": "EdDSA", "kid": "t1", "typ": "${TYP}"}`]) {
    const h = b64u(raw);
    const jws = `${h}.${p}.${edSign(null, Buffer.from(`${h}.${p}`), privateKey).toString("base64url")}`;
    assert.equal(code(() => verifyAuthenticity(jws, { jwks, now: NOW })), "malformed");
  }
});

test("register_matched after 2027-01-01 still verifies: the transition binds the MVF file's issue date, which the issuer checks", () => {
  const c = claims({ decision: "verified", identity_verified: true, assurance: "register_matched",
    entity: { kind: "company", name: "Shop, S.L.", country: "ES", identifier: { scheme: "ES-CIF", value: "B00000000" }, register: "VIES" },
    evidence: { domain_control: { method: "dns-txt", checked_at: t }, register_match: { method: "register-lookup", source: "VIES", checked_at: t }, representation: null } });
  const later = Date.parse("2027-03-01T00:00:00Z") / 1000;
  assert.equal(code(() => verifyAuthenticity(sign({ ...c, iat: later, nbf: later, exp: later + 3600 }), { jwks, now: later + 60 })), "valid");
  assert.equal(consumerOutcome({ ...c }, { requireRepresentation: true }), "escalate");
});
