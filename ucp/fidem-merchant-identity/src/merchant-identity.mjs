/**
 * Reference verifier for the draft `com.fidemcheck.merchant_identity` signal
 * (profile `com.fidemcheck.merchant_identity/1`) under the UCP
 * verifier-attestation envelope.
 *
 * Dependency-free: Node >= 20, `node:crypto` only. Two layers, as the envelope
 * requires (section 5):
 *
 *   verifyAuthenticity(jws, { jwks, now })   the verifier's job. Protected
 *     header exactly {alg, kid, typ} in RFC 8785 bytes, typ, alg, kid
 *     resolved inside the pinned JWKS, Ed25519 signature over the RFC 7515
 *     signing input, payload bytes are RFC 8785 (JCS) canonical, issuer and
 *     profile pinned, claims well formed, validity window and lifetime cap.
 *
 *   checkScope(claims, { merchantDomain })   the consumer's job. The claim is
 *     about the domain the agent is about to pay, not some other domain.
 *
 * `consumerOutcome(claims, policy)` is NON-NORMATIVE guidance only: it shows how
 * an agent or payment-policy engine might route a verified claim. The claim
 * states facts about who operates a domain; what to do with them is the
 * consumer's policy.
 */
import { createPublicKey, verify as edVerify } from "node:crypto";

export const SIGNAL = "com.fidemcheck.merchant_identity";
export const PROFILE = "com.fidemcheck.merchant_identity/1";
export const TYP = "application/fidem-merchant-identity+jwt";
export const ISSUER = "https://fidemcheck.com";
export const MAX_LIFETIME_S = 86400; // 24 h

export const DECISIONS = [
  "verified", "domain_proven", "in_review", "not_verified",
  "expired", "revoked", "invalid_file", "fictitious_demo",
];
export const ASSURANCE = ["representation_proven", "register_matched", "domain_controlled", "none"];

export class MerchantIdentityError extends Error {
  constructor(code, message) {
    super(message ?? code);
    this.code = code;
  }
}
const fail = (code, msg) => { throw new MerchantIdentityError(code, msg); };

// RFC 8785 (JCS) for the value types this profile uses: objects, arrays,
// strings, booleans, null and integers. Floats are not allowed in the payload,
// which keeps the canonical form exact without the ECMAScript number rules.
export function jcs(v) {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new TypeError("only safe integers are allowed in this profile");
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  if (typeof v === "object") {
    return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  throw new TypeError(`type not allowed: ${typeof v}`);
}

const b64uDecode = (s) => {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) fail("malformed", "not base64url");
  return Buffer.from(s, "base64url");
};

const isInstant = (s) => typeof s === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s) && !Number.isNaN(Date.parse(s));
const isDomain = (s) => typeof s === "string" && /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/.test(s);
const isInt = (n) => Number.isSafeInteger(n) && n >= 0;

/** Structural check of the claim set. Throws `invalid_claims` naming the first problem. */
export function checkClaims(c) {
  const bad = (what) => fail("invalid_claims", what);
  if (!c || typeof c !== "object" || Array.isArray(c)) bad("payload is not an object");
  for (const k of ["iss", "sub", "iat", "nbf", "exp", "jti", "profile", "domain", "decision", "identity_verified",
                   "assurance", "representation_proven", "entity", "evidence", "checked_at"]) {
    if (!(k in c)) bad(`missing ${k}`);
  }
  if (c.iss !== ISSUER) bad("iss");
  if (c.profile !== PROFILE) bad("profile");
  if (!isDomain(c.domain)) bad("domain");
  if (c.sub !== `domain:${c.domain}`) bad("sub must be domain:<domain>");
  if (![c.iat, c.nbf, c.exp].every(isInt)) bad("iat/nbf/exp must be integers");
  if (c.nbf > c.iat || c.exp <= c.iat) bad("validity window");
  if (c.exp - c.iat > MAX_LIFETIME_S) bad("lifetime longer than 24 h");
  if (typeof c.jti !== "string" || c.jti.length < 8) bad("jti");
  if (!DECISIONS.includes(c.decision)) bad("decision");
  if (typeof c.identity_verified !== "boolean") bad("identity_verified");
  if (c.identity_verified !== (c.decision === "verified")) bad("identity_verified must be true exactly when decision is verified");
  if (!ASSURANCE.includes(c.assurance)) bad("assurance");
  if (typeof c.representation_proven !== "boolean") bad("representation_proven");
  if (c.representation_proven !== (c.assurance === "representation_proven")) bad("representation_proven must match assurance");
  if (c.decision === "verified" && !["representation_proven", "register_matched"].includes(c.assurance)) bad("verified needs register_matched or better");
  if (!isInstant(c.checked_at)) bad("checked_at");

  const e = c.entity;
  if (e !== null) {
    if (typeof e !== "object" || !["company", "sole_trader"].includes(e.kind)) bad("entity.kind");
    if (typeof e.country !== "string" || !/^[A-Z]{2}$/.test(e.country)) bad("entity.country");
    if (e.kind === "company") {
      if (typeof e.name !== "string" || !e.name) bad("entity.name");
      if (!e.identifier || typeof e.identifier.scheme !== "string" || typeof e.identifier.value !== "string") bad("entity.identifier");
    } else {
      // Sole traders: the person's name and tax ID are never published, not even hashed (MVF section 4).
      if ("name" in e || "identifier" in e) bad("sole_trader must not carry name or identifier");
      if (typeof e.trade_name !== "string" || !e.trade_name) bad("entity.trade_name");
    }
    if (typeof e.register !== "string" || !e.register) bad("entity.register");
  } else if (c.assurance !== "none") {
    bad("entity can only be null when assurance is none");
  }
  if (e !== null && c.assurance === "none") bad("assurance none requires entity null");

  const ev = c.evidence;
  if (!ev || typeof ev !== "object") bad("evidence");
  for (const k of ["domain_control", "register_match", "representation"]) {
    if (!(k in ev)) bad(`evidence.${k}`);
    const x = ev[k];
    if (x !== null && (typeof x !== "object" || typeof x.method !== "string" || !isInstant(x.checked_at))) bad(`evidence.${k}`);
  }
  if (ev.register_match && typeof ev.register_match.source !== "string") bad("evidence.register_match.source");
  const needs = { representation_proven: ["domain_control", "register_match", "representation"],
                  register_matched: ["domain_control", "register_match"], domain_controlled: ["domain_control"], none: [] }[c.assurance];
  for (const k of needs) if (!ev[k]) bad(`assurance ${c.assurance} needs evidence.${k}`);
  if (c.assurance === "register_matched" && ev.representation) bad("register_matched with representation evidence should be representation_proven");

  if ("mvf" in c && c.mvf !== null) {
    if (typeof c.mvf.url !== "string" || !/^[0-9a-f]{64}$/.test(c.mvf.sha256 ?? "")) bad("mvf");
  }
  return c;
}

/**
 * Layer 1, authenticity. `jwks` is the PINNED key set for this signal (never the
 * envelope's provider_jwks hint). `now` is seconds since the epoch, injectable so
 * the committed vectors verify deterministically.
 */
export function verifyAuthenticity(jws, { jwks, now = Math.floor(Date.now() / 1000), skew = 60 } = {}) {
  if (typeof jws !== "string") fail("malformed", "jws is not a string");
  const parts = jws.split(".");
  if (parts.length !== 3) fail("malformed", "not a compact JWS");
  const [h64, p64, s64] = parts;

  let header, headerBytes;
  try { headerBytes = b64uDecode(h64).toString("utf8"); header = JSON.parse(headerBytes); } catch (e) { if (e.code) throw e; fail("malformed", "header is not JSON"); }
  if (!header || typeof header !== "object" || Array.isArray(header)) fail("malformed", "header is not an object");
  const hk = Object.keys(header).sort().join(",");
  if (hk !== "alg,kid,typ") fail("malformed", "protected header must carry exactly alg, kid, typ");
  let headerCanon;
  try { headerCanon = jcs(header); } catch { fail("malformed", "protected header is not JCS"); }
  if (headerCanon !== headerBytes) fail("malformed", "protected header is not JCS");
  if (header.typ !== TYP) fail("wrong_typ", header.typ);
  if (header.alg !== "EdDSA") fail("unsupported_alg", header.alg);

  const jwk = (jwks?.keys ?? []).find((k) => k.kid === header.kid);
  if (!jwk) fail("unknown_kid", header.kid);
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || (jwk.use && jwk.use !== "sig") || (jwk.alg && jwk.alg !== "EdDSA")) {
    fail("unknown_kid", "pinned key is not an Ed25519 signing key");
  }

  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
  const sig = b64uDecode(s64);
  if (sig.length !== 64 || !edVerify(null, Buffer.from(`${h64}.${p64}`, "ascii"), key, sig)) {
    fail("invalid_signature");
  }

  const payloadBytes = b64uDecode(p64).toString("utf8");
  let claims;
  try { claims = JSON.parse(payloadBytes); } catch { fail("invalid_claims", "payload is not JSON"); }
  let canon;
  try { canon = jcs(claims); } catch (e) { fail("invalid_claims", e.message); }
  if (canon !== payloadBytes) fail("non_canonical_payload");

  checkClaims(claims);
  if (now + skew < claims.nbf) fail("not_yet_valid");
  if (now - skew >= claims.exp) fail("expired");
  return { header, claims };
}

/** Layer 2, scope. The claim must be about the merchant domain in front of the consumer. */
export function checkScope(claims, { merchantDomain }) {
  const d = String(merchantDomain ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (claims.domain !== d) fail("wrong_domain", `${claims.domain} != ${d}`);
  return true;
}

/**
 * NON-NORMATIVE. One way a consumer might route an authentic, in-scope claim.
 * Identity is never sufficient to pay: amount, spending limit and payment
 * destination are checked separately by the consumer. Returns one of
 * `identity_ok`, `escalate` (ask the person, show the evidence), `block`.
 */
export function consumerOutcome(claims, { requireRepresentation = false } = {}) {
  if (claims.decision === "fictitious_demo") return "block";
  if (claims.decision !== "verified") return "escalate"; // not_verified is not fraud: ask, do not block
  if (requireRepresentation && !claims.representation_proven) return "escalate";
  return "identity_ok";
}
