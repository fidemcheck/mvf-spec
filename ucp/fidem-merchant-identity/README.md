# Fidem merchant-identity vectors (`com.fidemcheck.merchant_identity`)

Conformance reference for the draft merchant-identity signal under the UCP
verifier-attestation envelope: **which legal entity operates a merchant domain,
and how that was established**. Prose spec:
[`../spec/claim-types/merchant-identity.md`](../spec/claim-types/merchant-identity.md).

## What's here

| file | what it is |
|---|---|
| `src/merchant-identity.mjs` | dependency-free reference verifier (Node >= 20, `node:crypto`): authenticity, scope, non-normative outcome |
| `verify.mjs` | the gate: verifies the committed vectors, regenerates nothing |
| `test/merchant-identity.test.mjs` | 14 unit tests (sole-trader privacy, lifetime cap, header pinning and JCS bytes, entity and assurance, scope matching, ...) |
| `scripts/generate-vectors.mjs` | regenerates and self-validates the ten vectors with a throwaway fixture key |
| `vectors/vectors.json`, `vectors/test-jwks.json` | the committed vectors and the fixture public key |
| `cross-check/verify_python.py` | independent signature and JCS check with Python `cryptography` |

## Run it

```bash
npm test                              # unit tests + committed-vector gate, exit 0 iff all hold
python cross-check/verify_python.py   # second codebase, same bytes
```

The fixture key is created on every generator run and its private half is never
stored. It is not a Fidem production key; those are published at
`https://fidemcheck.com/.well-known/jwks.json`.

## Shape

- Compact JWS, EdDSA (Ed25519), header exactly `{alg, kid, typ}`, payload bytes RFC 8785.
- `typ`: `application/fidem-merchant-identity+jwt`.
- Claims: `iss`, `sub` (`domain:<domain>`), `iat`, `nbf`, `exp` (24 h at most), `jti`, `profile`,
  `domain`, `decision`, `identity_verified`, `assurance`, `representation_proven`, `entity`,
  `evidence`, optional `mvf`, `checked_at`.
- Scope: domain. The consumer compares `domain` with the merchant it is about to pay.
- Not asserted: payee or `payTo` ownership, safety, fraud.

## Against production

Fidem issues these claims today. Any integrator can check them with Fidem's published key:

```bash
node examples/integrator.mjs tienda-demo.fidemcheck.com   # live claim, fictitious demo shop: route "block"
node examples/cases.mjs                                    # six cases: demo, no claim, copied claim, verified, representation pending, expired
```

`vectors/production-demo.json` is a live production claim with the production key set, kept as a reproducible example.
