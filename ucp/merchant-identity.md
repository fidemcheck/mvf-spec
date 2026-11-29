> Proposed for the UCP verifier-attestation envelope ([trust-verdict/ucp-verifier-envelope](https://github.com/trust-verdict/ucp-verifier-envelope)). This copy lives next to MVF because the claim is issued from MVF files.

# Claim type: merchant-identity (`com.fidemcheck.merchant_identity`)

The merchant-identity profile of the [verifier-attestation envelope](https://github.com/trust-verdict/ucp-verifier-envelope/blob/main/spec/envelope.md):
a signed statement of **which legal entity operates a merchant domain, and how
that was established**. Domain-scoped, durable for at most 24 hours, verifiable
offline by anyone against the issuer's published keys.

Issuer: Fidem (`https://fidemcheck.com`). Owned and versioned by the issuer per
[GOVERNANCE.md](https://github.com/trust-verdict/ucp-verifier-envelope/blob/main/GOVERNANCE.md). The conformance vectors, the reference
verifier and the generator live in
[`fidem-merchant-identity/`](fidem-merchant-identity/) and are the
normative reference for everything below. This file is the prose spec; the
vectors are the test.

The registry has an identity claim type for the **agent** (`llc.facet.kya`) and
an observation about a **listing** (`xyz.twzrd.seller_observation`, proposed).
Neither says who is behind the merchant domain the agent is about to pay. This
profile fills that slot and nothing else.

## Signal

| | |
|---|---|
| signal key | `com.fidemcheck.merchant_identity` |
| profile | `com.fidemcheck.merchant_identity/1` |
| claim type | merchant-identity |
| scope | domain (bound to one merchant domain, reusable across sessions until `exp`) |
| envelope | compact JWS (RFC 7515) |
| alg | EdDSA (Ed25519) |
| payload bytes | RFC 8785 (JCS) canonical JSON; the protected header is JCS too |
| `typ` | `application/fidem-merchant-identity+jwt` |
| issuer | `https://fidemcheck.com` |
| pinned JWKS | `https://fidemcheck.com/.well-known/jwks.json` |
| current kid | `fidem-2026-12` |
| verifier | [`fidem-merchant-identity/src/merchant-identity.mjs`](fidem-merchant-identity/src/merchant-identity.mjs), dependency-free (Node >= 20) |

## Protected header

```json
{ "alg": "EdDSA", "kid": "<key id>", "typ": "application/fidem-merchant-identity+jwt" }
```

Exactly these three members, JCS-encoded. Any other member (`jku`, `x5u`,
`jwk`, ...) rejects as `malformed`, so the header can never point the verifier at
a key outside the pin. The verifier also compares the decoded header bytes with
their RFC 8785 form: the right three members in another order, or with
whitespace, reject as `malformed` too. The selected JWK MUST be `kty: OKP`, `crv: Ed25519`, and
when present `use: sig` and `alg: EdDSA`.

## Claims

JCS-sorted. Integers only, no floats.

| claim | required | meaning |
|---|---|---|
| `iss` | yes | `https://fidemcheck.com`. |
| `sub` | yes | `domain:<domain>`. |
| `domain` | yes | The merchant domain the claim is about, lowercase, no trailing dot. |
| `iat`, `nbf`, `exp` | yes | Seconds since the epoch. `exp - iat` MUST NOT exceed 86 400 (24 h) and MUST NOT outlive the underlying verification file. |
| `jti` | yes | Unique per issuance. |
| `profile` | yes | `com.fidemcheck.merchant_identity/1`. |
| `decision` | yes | `verified`, `domain_proven`, `in_review`, `not_verified`, `expired`, `revoked`, `invalid_file` or `fictitious_demo`. Same values as Fidem's public `check_shop` result. |
| `identity_verified` | yes | `true` exactly when `decision` is `verified`. |
| `assurance` | yes | How far the identity was established, see below. |
| `representation_proven` | yes | `true` exactly when `assurance` is `representation_proven`. |
| `entity` | yes | Who operates the domain. `null` exactly when `assurance` is `none`: a claim with `assurance: "none"` and an entity, or with an assurance level and `entity: null`, rejects as `invalid_claims`. Company: `kind: "company"`, `name`, `country` (ISO 3166-1 alpha-2), `identifier` (`scheme`, `value`; schemes as in MVF: `ES-CIF`, `EU-VAT`, `GB-COH`, `LEI`, ...), `register`. Sole trader: `kind: "sole_trader"`, `trade_name`, `country`, `register`, and never a person's name or tax ID, not even hashed. |
| `evidence` | yes | Three members, each `null` or `{ method, checked_at, ... }`: `domain_control` (for example `dns-txt`, `well-known-file`, `platform-plugin`), `register_match` (adds `source`, for example `VIES, European Commission` or `Companies House`, and `result`), `representation` (`representative-certificate` or `payee-verified-transfer`). |
| `mvf` | no | `{ url, sha256 }` of the signed verification file this claim was issued from (Fidem serves it at `https://fidemcheck.com/v/<domain>/merchant-verification.json`; the merchant may also serve it at `/.well-known/merchant-verification.json`). `sha256` is computed over the RFC 8785 canonical form of the whole file, signature included, so whitespace and member order do not change it. Lets a consumer fetch the full evidence out of band and check it is the same file. |
| `checked_at` | yes | RFC 3339 instant of the latest underlying check. |

### Assurance levels

| `assurance` | evidence required | plain meaning |
|---|---|---|
| `representation_proven` | domain control, register match, representation | The requester controls the domain, the company is in an official register, and the requester proved it represents that company. |
| `register_matched` | domain control, register match | As above, without proof of representation. Allowed only for company files issued before 2027-01-01 (transition, MVF section 6 step 7). A consumer MAY treat it as insufficient. |
| `domain_controlled` | domain control | The requester controls the domain; no register match. |
| `none` | none | Fidem holds no verified identity for the domain. `entity` is `null`. |

`decision: "verified"` requires `register_matched` or better.

The 2027-01-01 transition binds the issuer, not the claim verifier. It applies to
the issue date of the underlying MVF file, which the claim does not carry: a file
issued in December 2026 without proof of representation stays valid until it
expires, so a `register_matched` claim issued in 2027 can be correct. Fidem MUST
NOT issue `verified` with `register_matched` for a company file issued on or after
2027-01-01. A consumer that needs proof of representation sets that in its own
policy (`requireRepresentation` in the reference code) instead of reading dates.

## What this claim does NOT assert

- **Not the payee.** It does not say that an address, account or x402 `payTo`
  belongs to this entity or that the entity may receive funds there. Payment
  destination is checked separately by the consumer.
- **Not that the shop is safe**, honest, solvent, or will deliver.
- **Not that an unverified shop is fraudulent.** `not_verified` is the common
  case and means only that no verification is on record.
- **Not authority over other domains.** A claim about `brand.example` says
  nothing about `brand-outlet.example`.

## Scope: authenticity vs consumer check

The verifier's job is **authenticity**: genuine, unmodified, issued by
`https://fidemcheck.com` under a pinned `kid`, canonical bytes, well-formed
claims, inside its window. The consumer's job is **scope**: is it about the
merchant in front of me. The consumer MUST compare `domain` with the merchant
domain it is about to transact with (the origin of the UCP profile or checkout)
and reject on mismatch.

The `wrong-domain` vector is an authentic claim about a different domain. Its
signature verifies by design: a look-alike shop can copy a genuine claim
verbatim, and only the consumer knows which domain it is on.

## Consumer outcomes (non-normative)

How a payment-policy engine might use an authentic, in-scope claim:

| claim | suggested route |
|---|---|
| `decision: verified`, `representation_proven: true` | identity check satisfied; still check amount, limits and payee |
| `decision: verified`, `representation_proven: false` | identity check satisfied, or escalate if the policy requires representation |
| any other decision except `fictitious_demo` | escalate: ask the person and show the evidence (a `requires_escalation`-style outcome) |
| `fictitious_demo` | do not pay |
| no claim, or a claim that fails authenticity or scope | treat as absent; never as a negative fact about the merchant |

A signed negative (`not_verified`) is signed exactly like a positive one, so the
absence of a verification at a given time can be shown later.

## Issuance by Fidem today

Fidem's signing key is held by a separate signing service that the public API
cannot read. Claims are therefore issued ahead of time, renewed every 10 minutes
when less than 6 hours remain, and served by the API:

```
GET https://fidemcheck.com/api/v1/merchant-identity-signal?domain=<domain>
```

returns `{ signal, profile, domain, decision, expires_at, jwks, spec, jws }`
(`jwks` and `spec` are URLs), or 404 with
`{ signal, profile, domain, jwks, spec, jws: null, reason: "no_signal", note }`
when Fidem holds no signed verification record for the domain.
Claims are issued for every domain with a Fidem-signed verification file
(`verified`, `expired`, `revoked`) and for Fidem's fictitious demo shop
(`fictitious_demo`). Signed negatives for arbitrary domains are allowed by this
profile but not issued yet; a 404 means "no claim", never "fraud".

## Issuer position (section 8)

Identity is exempt from the non-party clause, and this profile restates the
facts so a consumer can judge them. Fidem does not operate, meter, settle or take
a fee on any transaction this claim may be used in, and holds no funds.
Merchants that complete verification may pay Fidem a flat subscription that does
not depend on any transaction or on the answer. Unverified domains are covered
free.

## Conformance vectors

Eighteen vectors against a fixed fixture JWKS
([`fidem-merchant-identity/vectors/`](fidem-merchant-identity/vectors/)),
verification time fixed at `2026-12-01T12:00:00Z`, presented merchant
`tienda.example`.

| vector | expected result |
|---|---|
| `valid` | verifies; in scope; identity check satisfied |
| `expired` | rejected, `expired` |
| `bad-signature` | rejected, `invalid_signature` |
| `tampered-payload` | rejected, `invalid_signature` (company identifier swapped under a genuine signature) |
| `rotated-key` | rejected, `unknown_kid` |
| `wrong-domain` | signature verifies by design; consumer rejects, `wrong_domain` |
| `missing-field` | rejected, `invalid_claims` |
| `representation-not-proven` | verifies; escalates under a policy that requires representation |
| `not-verified` | verifies (signed negative); consumer escalates, does not block |
| `non-canonical-payload` | rejected, `non_canonical_payload` |
| `null-entity-with-assurance` | rejected, `invalid_claims` (an assurance level with nobody named) |
| `entity-without-assurance` | rejected, `invalid_claims` (a full company with `assurance: "none"`) |
| `fictitious-demo` | verifies; consumer blocks (the decision production returns today) |
| `not-yet-valid` | rejected, `not_yet_valid` |
| `extra-header-member` | rejected, `malformed` (`jku` in the header) |
| `non-canonical-header` | rejected, `malformed` (right members, not RFC 8785 bytes) |
| `wrong-typ` | rejected, `wrong_typ` |
| `unsupported-alg` | rejected, `unsupported_alg` |

Every vector that rejects for a structural or header rule names the rule it must
fail on (`expect.reason`), so a vector that fails for some other reason does not
count, and removing any one of those rules from the verifier turns the gate red.
The gate also verifies `production-demo.json`, the claim Fidem production issued
for its fictitious demo shop, against the production key set committed beside it,
at an instant inside its own validity window.

```bash
cd fidem-merchant-identity
npm test                              # 14 unit tests, then verify.mjs over the committed vectors (34 assertions)
python cross-check/verify_python.py   # independent signature + JCS check (payload and header) with Python cryptography
```

`npm test` has no dependencies and needs no network. The Python cross-check needs
the `cryptography` package, which CI installs from PyPI; the check itself reads
only committed files.
