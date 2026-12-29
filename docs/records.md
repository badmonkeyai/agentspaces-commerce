# Records

Written for: Java developers who write or read mandates and orders, and anyone who builds a twin of these records in another language.

A group that trades keeps its mandates and orders as entries of its `commerce` space. This library holds the records those entries carry. The AgentSpaces specification defines the names (SPEC §7.6 and §8), and golden CBOR vectors pin the bytes.

## The reserved names

The core's `ai.badmonkey.agentspaces.api.ad.Reserved` holds every name, so a peer can advertise and find a trading party without this library:

| Name | Constant | What it means |
|---|---|---|
| `aspace:cap/commerce` | `Reserved.CAPABILITY_COMMERCE` | A capability a peer advertises to say what it does in a trade. |
| `role` | `Reserved.ROLE` | The capability's required parameter: `merchant`, `shopper`, or `payment` (`Reserved.COMMERCE_ROLES`). |
| `profile` | `Reserved.PROFILE` | An optional parameter: the URL of the merchant's UCP business profile, at `/.well-known/ucp`. |
| `ucp` | `Reserved.UCP` | An optional parameter: a comma-separated list of the UCP capability ids the peer serves. |
| `jwk` | `Reserved.JWK` | An optional parameter: the public key the peer signs mandates with, as an RFC 7517 JWK in JSON. |
| `commerce` | `Reserved.SPACE_COMMERCE` | The space for mandates and orders. A group creates it with `LEASE_RACE`, `AUTHORIZER` admission, and a one-year lease on its entries, and only when it trades. |

A reader without this library sees `commerce` entries as typed maps.

## Mandate

`Mandate(schemaVersion, id, kind, role, cart, counterparty, basis, credential, state, at)` carries one AP2 mandate as an entry.

| Field | What it holds |
|---|---|
| `schemaVersion` | `Mandate.VERSION`, which is 1. |
| `id` | The mandate's id. It must not be blank. |
| `kind` | `checkout` or `payment` (`Mandate.KINDS`). |
| `role` | Who wrote it: `merchant`, `shopper`, or `payment` (`Mandate.ROLES`). |
| `cart` | What the mandate is about, as a `Cart`. |
| `counterparty` | The other party: a peer id or a profile URL. It defaults to the empty string. |
| `basis` | What a shopper's mandate rests on, as a `Basis`. It defaults to `Basis.NONE`. |
| `credential` | The AP2 verifiable credential as issued, its public parts only, as a map. |
| `state` | `issued`, `settled`, `refused`, or `expired` (`Mandate.STATES`). `withState` returns a copy in another state. |
| `at` | When the mandate was written. |

The `credential` map uses four keys:

| Key | Constant | What it holds |
|---|---|---|
| `issuerSignedJwt` | `Mandate.ISSUER_SIGNED_JWT` | The issuer-signed JWT of the credential, in compact form. |
| `disclosures` | `Mandate.DISCLOSURES` | The selective disclosures, as a list of strings. |
| `kbJwt` | `Mandate.KB_JWT` | The key-binding JWT, in compact form. |
| `checkoutJwt` | `Mandate.CHECKOUT_JWT` | The merchant-signed checkout JWT that a payment mandate binds to. |

No instrument, private key, or payment token appears in a mandate. The issuer signs with a key it keeps outside this library.

## Cart and Basis

`Cart(items, total, currency)` holds at most 64 items (`Cart.MAX_ITEMS`). The total is in ISO 4217 minor units, so 3000 in `EUR` is 30 euros, and the currency is a three-letter ISO 4217 code. Each `Cart.Item(sku, title, quantity, unitPrice)` names the UCP item id as its `sku`, with a quantity of at least one and a unit price that is not negative. `itemsTotal()` sums the items, and `Mandates.verify` compares that sum with `total`.

`Basis(approval, decision)` names what a shopper's mandate rests on: the id of an approval a person gave, or the id of a decision a jury of agents took. Both are empty for a merchant's or a payment party's mandate. The record accepts a shopper's mandate without a basis, and a reader that requires one refuses it by its own rule.

## Order

`Order(schemaVersion, id, mandate, status, fulfillment, permalink, at)` carries the UCP order a mandate led to. `mandate` is the id of the checkout mandate. `status` is one of the UCP checkout statuses as published: `incomplete`, `requires_escalation`, `ready_for_complete`, `complete_in_progress`, `completed`, or `canceled` (`Order.STATUSES`). `fulfillment` is the fulfillment as the merchant reports it, in UCP's shape, and `permalink` is where a person sees the order.

## What a record refuses

Each constructor refuses what the record must never carry, so a bad value fails where code builds it:

- a mandate with a null or blank id, an unknown kind, role, or state, a null cart, or a null time;
- an order with a null id, an unknown status, or a null time;
- a cart with more than 64 items, a negative total, or a currency that is not three letters;
- an item with a null sku, a quantity below one, or a negative unit price.

A null optional field (a counterparty, a basis, a credential, a fulfillment, a permalink, a title) becomes its empty value.

## The bytes

Records travel between peers in the canonical CBOR of `agentspaces-common`. Three golden vectors under `src/test/resources/vectors` pin the core trade bytes: `mandate_cbor`, `order_cbor`, and `capability_commerce_cbor` (a merchant's `CapabilityAdvertisement`). Four additional vectors pin the deployment and runtime compute billing records (`ai.badmonkey.agentspaces.commerce.billing`): `billing_event_cbor`, `rate_card_cbor`, `ledger_entry_cbor`, and `billing_statement_cbor`. Four open marketplace/attestation vectors pin `receipt_cbor`, `entitlement_cbor`, `usage_attestation_cbor`, and `peer_key_binding_cbor`. The Python client (`agentspaces.commerce`), the TypeScript client (`commerce.ts`), and the Clojure bindings (`agentspaces.commerce`) read the core trade vectors and round-trip them byte for byte. [CONTRIBUTING.md](../CONTRIBUTING.md) says how to change a record without breaking those readers.

## Marketplace, entitlement, and attestation records

These records carry what happens after an order: the money moving, the right to run what was bought, the use that was metered, and the key a peer trades with. A seller who sells a model as a two-replica rental, for example, signs an `Entitlement` with `licenseKind` `rental` and `maxReplicas` 2, and a reader checks the signature, the parties, the replica cap and the window with `Entitlements.verify`.

| Record | What it is for |
|---|---|
| `Receipt` | Proof that an order settled or was refunded, with each party's share of the fee. `status` is `settled`, `refunded`, `partially_refunded` or `failed` (`Receipt.STATUSES`). |
| `Entitlement` | A signed licence to run an artifact, named by its digest. `licenseKind` is `perpetual`, `rental`, `seat` or `open_source` (`Entitlement.LICENSE_KINDS`). |
| `UsageAttestation` | A provider's signed statement of how much a consumer used in a window. `kind` is `deployment_uptime`, `runtime_compute`, `task_execution` or `storage` (`UsageAttestation.KINDS`). |
| `PeerKeyBinding` | A peer's signed statement that a commerce key is its own, so a reader can trust that key for mandates. |

The fields:

- `Receipt(schemaVersion, id, orderId, mandateId, processor, settlementRef, amount, currency, status, splits, at)`.
- `Entitlement(schemaVersion, id, artifactDigest, buyerId, sellerId, licenseKind, maxReplicas, validFrom, validUntil, issuerKid, credential, at)`.
- `UsageAttestation(schemaVersion, id, kind, runRoot, subjectId, providerId, consumerId, unit, quantity, windowStart, windowEnd, issuerKid, credential, at)`.
- `PeerKeyBinding(schemaVersion, id, peerId, role, commerceKid, jwkThumbprint, commerceJwk, issuedAt, expiresAt, identityKid, attestationJwt)`. It binds a P-256 or Ed25519 commerce JWK by its RFC 7638 thumbprint to a peer id and a commerce role.

## Deployment and runtime compute billing records

The `ai.badmonkey.agentspaces.commerce.billing` package bills a deployment and the compute it runs. A host calls its callbacks at each step of a deployment's life, and the accountant prices each step with a rate card and writes it to a ledger. It runs no background work: nothing is billed unless the host calls. For example, a host that is asked to deploy calls `onDeployRequested` with a reserve of 500 minor units (5 euros in `EUR`); the accountant places a `hold` on the account, or refuses the deploy when the account cannot cover it. When the deployment stops, `onDeploymentStopped` charges the time it ran against the hold and releases the rest.

| Record or type | What it is for |
|---|---|
| `BillingEvent` | One billable step, such as a deploy, a scale, an invocation or a stretch of compute. An event id is charged once, however often it arrives. |
| `RateCard` | The prices: each `Rate(category, unit, tier, unitPrice, perUnits, minimumCharge)` prices one unit, such as `replica_hour` or `token`, and rounds up without overflow. |
| `LedgerEntry` | One line of the account's history: a `hold`, `charge`, `credit`, `release`, `refund`, `split` or `clawback`. Entries never change once written. |
| `BillingStatement` | The totals for an account or a correlation id over a period: credited, charged, held, refunded and due, by category. |
| `DeploymentBillingCallback`, `RuntimeComputeBillingCallback` | The calls a host makes at deploy, scale, an active interval, stop, an invocation, and compute use. `BillingAccountant` implements both over a `BillingLedger`, and `InMemoryBillingLedger` is the ledger for a single process and for tests. |

The fields:

- `BillingEvent(schemaVersion, id, category, action, accountId, providerId, subjectId, correlationId, unit, quantity, currency, unitPrice, metadata, at)`, where `category` is `deployment`, `runtime_compute`, `task` or `workflow`.
- `RateCard(schemaVersion, id, currency, rates, effectiveFrom)`.
- `LedgerEntry(schemaVersion, id, eventId, entryKind, category, accountId, counterpartyId, subjectId, correlationId, amount, currency, description, at)`.
- `BillingStatement(schemaVersion, subjectId, currency, totalCredited, totalCharged, totalHeld, totalRefunded, netDue, byCategory, entries, periodStart, periodEnd, generatedAt)`.
