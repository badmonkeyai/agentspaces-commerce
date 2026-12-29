# Verification

Written for: developers who verify mandates, entitlements, usage attestations, and peer key bindings, and reviewers who need to know what verification proves and what it leaves to the caller.

`Mandates.verifyStrict(mandate, trustSet, options, now)` checks one mandate's AP2 credential chain and returns a `Verdict(valid, reason, issuer)`. It reads no policy, calls no network, and keeps no internal state, so it runs wherever a member reads the entry. What a verdict means for a trade is the caller's decision. (`Mandates.verify(mandate, trustedIssuers, now)` remains as a `0.6.0` compatibility profile using a flat trust map and `VerificationOptions.COMPAT`.)

## Trust separation

`Mandates.TrustSet(users, merchants, paymentIssuers)` maps a key id (`kid`) to a public key per role so a trusted merchant cannot forge a user checkout mandate or a payment mandate. The caller builds the trust set from verified advertisements (see `PeerKeyBinding.verify` / `PeerKeyBinding.verifyScoped`), a key store, or a directory. The library never fetches or adds a key on its own.

## The strict checks, in order

The check stops at the first failure and names it in `reason`. On success, `reason` is `ok` and `issuer` is the `kid` of the issuer-signed JWT.

1. **Replay detection.** `mandate.id()`, the raw credential digest, the canonical signing-input digest (invariant to ECDSA high-S/low-S malleability), and any `jti` are checked against `options.seenMandateIds()`. Callers obtain all keys to record via `Mandates.replayKeys(mandate)`.
2. **The cart adds up.** The sum of the items' subtotals equals the cart's `total` without `long` overflow.
3. **The credential carries a canonical compact JWT.** All three Base64URL segments are verified to be canonical unpadded RFC 4648 §5 Base64URL, with strict duplicate-key and trailing-token rejection on JSON payloads.
4. **The type and kind match.** `vct` is one of `Mandates.VCTS` and agrees with `mandate.kind()`.
5. **The role-scoped issuer is trusted and the signature verifies.** The JWT is ES256 (P-256) or EdDSA (Ed25519), carries no `crit` header or `b64: false`, and verifies under `trustSet.users()` (checkout) or `trustSet.paymentIssuers()` (payment).
6. **Time bounds hold.** `exp` (required in `STRICT`) and `nbf` (if present) are integral epoch seconds within valid `Instant` bounds.
7. **Closed checkout mandates bind their checkout.** For `mandate.checkout.1`, `checkout_hash` is the digest of `checkout_jwt`, which verifies under `trustSet.merchants()`, rejects non-checkout protocol `typ`/`vct`, matches `expires_at`/`exp`, `currency`, `total`/`totals`, `line_items` (SKU, quantity, unit price), and `mandate.counterparty() == checkout.kid()`.
8. **Closed payment mandates bind transaction, amount, and payee.** For `mandate.payment.1`, `checkoutJwt` is required in `STRICT`, `transaction_id` matches its digest, `checkout_jwt` is verified, `payment_amount` matches cart total and currency, and `payee` matches `mandate.counterparty()`.
9. **Open mandates enforce bounds.** For `mandate.checkout.open.1` and `mandate.payment.open.1`, `max_amount`, `currency`, optional `payee`, and optional non-empty `allowed_merchants` are enforced.
10. **The key binding holds.** When `cnf.jwk` is present, `kbJwt` is required in `STRICT`, must have `typ == "kb+jwt"`, verify under `cnf.jwk`, match `expectedAudience` (when configured), pass `exp`/`nbf`/`iat` bounds, and match `sd_hash` over `issuerSignedJwt + "~" + disclosures`.

## Entitlements, usage attestations, and peer key bindings

Each of the other signed records has its own check, which works like `Mandates.verify`: it takes the JWT and the keys the reader trusts, and returns a verdict that names the reason when it refuses. A buyer's runtime, for example, checks an `Entitlement` before it runs a bought artifact, and a reader checks a `PeerKeyBinding` before it trusts a new merchant key for mandates.

| Check | What it accepts |
|---|---|
| `Entitlements.verify`, `Entitlements.verifyJwt` | A JWT of type `entitlement+jwt`, signed with ES256 or EdDSA by a trusted issuer `kid`, whose `vct`, buyer, seller and artifact digest match the record, with `max_replicas` and a `nbf` to `exp` window that holds now. |
| `UsageAttestations.verify`, `UsageAttestations.verifyScoped` | A JWT of type `usage-attestation+jwt` from a provider the reader trusts for that subject, with its `vct`, the metered quantities and the time window. `verifyScoped` trusts keys per provider, as a strict `subject#version` fragment or a `Map<String, Map<String, PublicKey>>`. |
| `PeerKeyBinding.verify`, `PeerKeyBinding.verifyScoped` | A JWT of type `peer-key-binding+jwt` signed by the peer's identity key, not expired, whose RFC 7638 thumbprint matches the commerce JWK it binds. Only then does the key join `Mandates.TrustSet`. |

## Jose

`Jose` is the small part of JOSE that mandates, entitlements, and attestations use, over Nimbus JOSE + JWT (ES256) and Java 21 Ed25519 (EdDSA / RFC 8037 OKP JWKs):

| Method | What it does |
|---|---|
| `sign(header, payload, privateKey)` / `signEd25519(...)` | Compact ES256 (P-256) or EdDSA (Ed25519) JWT; refuses mismatched explicit `alg`. |
| `parse(compact)` | Parses a compact JWT with strict canonical unpadded Base64URL and duplicate-key JSON rejection. |
| `verify(jwt, publicKey)` | Verifies ES256 (P-256) or EdDSA (Ed25519), rejecting `crit` and `b64: false`. |
| `digest(s)`, `base64url`, `fromBase64url`, `sha256` | Canonical RFC 4648 §5 Base64URL and SHA-256 digests. |
| `generateP256()`, `generateEd25519()` | Fresh P-256 or Ed25519 key pairs. |
| `toJwk`, `fromJwk`, `toOkpJwk`, `fromOkpJwk`, `fromAnyJwk`, `jwkThumbprint` | RFC 7517 P-256 EC JWKs, RFC 8037 Ed25519 OKP JWKs, and RFC 7638 SHA-256 thumbprints. |
