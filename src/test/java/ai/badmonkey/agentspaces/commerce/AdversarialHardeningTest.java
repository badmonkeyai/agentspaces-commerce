/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package ai.badmonkey.agentspaces.commerce;

import ai.badmonkey.agentspaces.commerce.billing.BillingAccountant;
import ai.badmonkey.agentspaces.commerce.billing.BillingEvent;
import ai.badmonkey.agentspaces.commerce.billing.BillingStatement;
import ai.badmonkey.agentspaces.commerce.billing.ComputeContext;
import ai.badmonkey.agentspaces.commerce.billing.ComputeUsage;
import ai.badmonkey.agentspaces.commerce.billing.InMemoryBillingLedger;
import ai.badmonkey.agentspaces.commerce.billing.LedgerEntry;
import ai.badmonkey.agentspaces.commerce.billing.RateCard;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Adversarial security & conservation regression suite for agentspaces-commerce. */
class AdversarialHardeningTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");

    @Test
    void mandateStrictBlocksUnsignedIdReplayUrlCounterpartyBypassAndEmptyAllowedMerchants() {
        KeyPair user = Jose.generateP256();
        KeyPair merchant = Jose.generateP256();
        Mandates.TrustSet trust = new Mandates.TrustSet(
                Map.of("user-1", user.getPublic()),
                Map.of("merchant-1", merchant.getPublic()),
                Map.of());

        String checkoutJwt = Jose.sign(Map.of("kid", "merchant-1"),
                Map.of("id", "chk-1", "currency", "USD",
                        "totals", List.of(Map.of("type", "total", "amount", 500)),
                        "line_items", List.of(Map.of("sku", "sku-a", "quantity", 1, "unit_price", 500)),
                        "exp", NOW.plusSeconds(300).getEpochSecond()),
                merchant.getPrivate());
        String issuerJwt = Jose.sign(Map.of("kid", "user-1", "typ", "dc+sd-jwt"),
                Map.of("vct", Mandates.VCT_CHECKOUT, "checkout_jwt", checkoutJwt,
                        "checkout_hash", Jose.digest(checkoutJwt),
                        "exp", NOW.plusSeconds(300).getEpochSecond()),
                user.getPrivate());
        Cart cart = new Cart(List.of(new Cart.Item("sku-a", "Item A", 1, 500)), 500, "USD");
        Mandate m1 = new Mandate(Mandate.VERSION, "mnd-1", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, issuerJwt), Mandate.ISSUED, NOW);

        assertThat(Mandates.verifyStrict(m1, trust, NOW).valid()).isTrue();

        // 1. Renaming outer Mandate.id cannot bypass replay detection when credential digest is recorded
        Mandate renamed = new Mandate(Mandate.VERSION, "mnd-renamed", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, m1.credential(), Mandate.ISSUED, NOW);
        var opts = Mandates.VerificationOptions.STRICT.withSeenMandateIds(Set.of(Jose.digest(issuerJwt)));
        assertThat(Mandates.verifyStrict(renamed, trust, opts, NOW).reason()).contains("replayed");

        // 2. URL or blank counterparty can no longer bypass merchant kid check
        Mandate urlCp = new Mandate(Mandate.VERSION, "mnd-url", Mandate.CHECKOUT, "shopper", cart, "https://evil.test",
                Basis.NONE, m1.credential(), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(urlCp, trust, NOW).reason()).contains("does not match counterparty");

        // 3. Swapping SKU in cart while keeping same total fails line_items binding
        Cart swappedSku = new Cart(List.of(new Cart.Item("sku-evil", "Evil", 1, 500)), 500, "USD");
        Mandate swapped = new Mandate(Mandate.VERSION, "mnd-sku", Mandate.CHECKOUT, "shopper", swappedSku, "merchant-1",
                Basis.NONE, m1.credential(), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(swapped, trust, NOW).reason()).contains("line_items");

        // 4. Open mandate with empty allowed_merchants: [] fails closed
        String openEmptyJwt = Jose.sign(Map.of("kid", "user-1"),
                Map.of("vct", Mandates.VCT_CHECKOUT_OPEN, "max_amount", 1000, "currency", "USD",
                        "allowed_merchants", List.of(), "exp", NOW.plusSeconds(300).getEpochSecond()),
                user.getPrivate());
        Mandate openEmpty = new Mandate(Mandate.VERSION, "mnd-open", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, openEmptyJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(openEmpty, trust, NOW).reason()).contains("allowed_merchants");
    }

    @Test
    void peerKeyBindingAndUsageAttestationBlockCrossPeerImpersonationAndJoseRejectsCrit() {
        KeyPair peerA = Jose.generateEd25519();
        KeyPair peerB = Jose.generateEd25519();
        KeyPair rogueP256 = Jose.generateP256();

        Map<String, PublicKey> trusted = Map.of("peer-A", peerA.getPublic(), "peer-B", peerB.getPublic());

        // Compromised trusted Peer B attempts to sign a binding claiming to be Peer A
        PeerKeyBinding forged = PeerKeyBinding.issue(
                "bind-evil", "peer-A", "payment", "pay-A",
                Jose.toJwk((ECPublicKey) rogueP256.getPublic(), "pay-A"),
                NOW, NOW.plusSeconds(3600), "peer-B", peerB.getPrivate());
        assertThat(PeerKeyBinding.verify(forged, trusted, "peer-A", "payment", NOW.plusSeconds(10)).valid()).isFalse();

        // Provider B attempts to sign usage attestation claiming to be Provider A
        UsageAttestation forgedAtt = UsageAttestations.sign(
                "att-evil", UsageAttestation.KIND_RUNTIME_COMPUTE, "run:1", "subj-1",
                "peer-A", "org-buyer", "tokens", 1000L, NOW.minusSeconds(10), NOW,
                "peer-B", peerB.getPrivate(), NOW);
        assertThat(UsageAttestations.verify(forgedAtt, trusted, "peer-A", "org-buyer").valid()).isFalse();

        // Stateless Entitlements.verifyJwt
        KeyPair market = Jose.generateEd25519();
        Entitlement ent = Entitlements.issue("ent-jwt-1", "sha256:art", "org-buyer", "org-seller",
                Entitlement.LICENSE_SEAT, 2, NOW, NOW.plusSeconds(3600), "mkt-1", market.getPrivate(), NOW);
        String jwt = String.valueOf(ent.credential().get(Entitlement.JWT_KEY));
        assertThat(Entitlements.verifyJwt(jwt, Map.of("mkt-1", market.getPublic()), "org-buyer", "sha256:art", 2, NOW.plusSeconds(5)).valid())
                .isTrue();
        assertThat(Entitlements.verifyJwt(jwt, Map.of("mkt-1", market.getPublic()), "org-evil", "sha256:art", 1, NOW.plusSeconds(5)).valid())
                .isFalse();

        // Jose rejects EdDSA crit header & parse(null) throws IllegalArgumentException (not NPE)
        String critJwt = Jose.signEd25519(Map.of("kid", "peer-A", "crit", List.of("b64")), Map.of("a", 1), peerA.getPrivate());
        assertThat(Jose.verify(Jose.parse(critJwt), peerA.getPublic())).isFalse();
        assertThatThrownBy(() -> Jose.parse(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Cart(List.of(), 0L, "usd")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Receipt(Receipt.VERSION, "r1", "", "", "p", "ref", 100L, "USD",
                Receipt.SETTLED, Map.of("a", 80L, "b", 50L), NOW)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void inMemoryLedgerRefundConservesTotalValueAndComputeUsageIsAtomic() {
        InMemoryBillingLedger ledger = new InMemoryBillingLedger();
        ledger.credit("org-buyer", 10_000L, "USD", "dep-1", "initial", NOW);

        var hold = ledger.hold("org-buyer", 1_000L, "USD", BillingEvent.CATEGORY_TASK, "wf-1", "t-1", "h-1", "hold", NOW);
        ledger.captureHold(hold.id(), "ev-1", 1_000L, BillingEvent.CATEGORY_TASK, "org-seller", "org-platform", 1000, "settle", NOW);

        // Partial refund 250 -> seller clawed back 225 (avail 675), platform clawed back 25 (avail 75), buyer avail 9250 -> total 10_000!
        ledger.refund("ev-1", "ref-1", 250L, "partial", NOW.plusSeconds(10));
        long sum = ledger.balance("org-buyer", "USD").available()
                + ledger.balance("org-seller", "USD").available()
                + ledger.balance("org-platform", "USD").available();
        assertThat(sum).isEqualTo(10_000L);
        assertThat(ledger.balance("org-seller", "USD").available()).isEqualTo(675L);
        assertThat(ledger.balance("org-platform", "USD").available()).isEqualTo(75L);

        // Statement totalHeld must be 0 after hold capture, and correlation netDue must not be zeroed by splits
        BillingStatement corrStmt = ledger.statementByCorrelation("wf-1", "USD", NOW.plusSeconds(20));
        assertThat(corrStmt.totalHeld()).isZero();
        assertThat(corrStmt.netDue()).isEqualTo(750L);

        // Atomic multi-dimension compute usage: if total exceeds remaining balance, ZERO dimensions are charged
        RateCard rc = new RateCard(RateCard.VERSION, "rc-atom", "USD", List.of(
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_CPU_MILLISECOND, "std", 100L, 1L, 0L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_TOKEN, "std", 10_000L, 1L, 0L)
        ), NOW);
        BillingAccountant acct = new BillingAccountant(ledger, rc, "org-platform", 1000);
        long buyerAvailBefore = ledger.balance("org-buyer", "USD").available();
        var denied = acct.onComputeUsage(
                new ComputeContext("ev-atom", "agent-1", "org-buyer", "org-seller", "wf-atom", "std", "USD", Map.of()),
                new ComputeUsage(5L, 0L, 0L, 1L, 0L, 0L), // 500 + 10_000 = 10_500 > 9_250
                NOW.plusSeconds(30));
        assertThat(denied.accepted()).isFalse();
        assertThat(ledger.balance("org-buyer", "USD").available()).isEqualTo(buyerAvailBefore);
    }

    @Test
    void round2CryptoHardeningBlocksMalleabilityPrefixCollisionsNullClaimsAndLineItemBypass() {
        KeyPair user = Jose.generateP256();
        KeyPair merchant = Jose.generateP256();
        Mandates.TrustSet trust = new Mandates.TrustSet(
                Map.of("user-1", user.getPublic()),
                Map.of("merchant-1", merchant.getPublic()),
                Map.of());

        Cart cart = new Cart(List.of(new Cart.Item("sku-a", "Item A", 1, 500)), 500, "USD");
        String checkoutJwt = Jose.sign(Map.of("kid", "merchant-1"),
                Map.of("id", "chk-r2", "currency", "USD",
                        "totals", List.of(Map.of("type", "total", "amount", 500)),
                        "line_items", List.of(Map.of("sku", "sku-a", "quantity", 1, "unit_price", 500)),
                        "exp", NOW.plusSeconds(300).getEpochSecond()),
                merchant.getPrivate());
        String issuerJwt = Jose.sign(Map.of("kid", "user-1", "typ", "dc+sd-jwt"),
                Map.of("vct", Mandates.VCT_CHECKOUT, "checkout_jwt", checkoutJwt,
                        "checkout_hash", Jose.digest(checkoutJwt),
                        "exp", NOW.plusSeconds(300).getEpochSecond()),
                user.getPrivate());
        Mandate m1 = new Mandate(Mandate.VERSION, "mnd-r2", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, issuerJwt), Mandate.ISSUED, NOW);

        // C-01: Non-canonical base64url suffix (= / !) rejected by Jose.parse
        assertThatThrownBy(() -> Jose.parse(issuerJwt + "=")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Jose.parse(issuerJwt + "!")).isInstanceOf(IllegalArgumentException.class);

        // C-01: ES256 high-S signature malleability cannot bypass replay detection via Mandates.replayKeys
        String[] parts = issuerJwt.split("\\.");
        byte[] sigBytes = Jose.fromBase64url(parts[2]);
        BigInteger n = new BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sigBytes, 32, 64));
        byte[] flippedS = n.subtract(s).toByteArray();
        byte[] malleableSig = new byte[64];
        System.arraycopy(sigBytes, 0, malleableSig, 0, 32);
        int srcPos = Math.max(0, flippedS.length - 32);
        int copyLen = Math.min(32, flippedS.length);
        System.arraycopy(flippedS, srcPos, malleableSig, 64 - copyLen, copyLen);
        String malleableJwt = parts[0] + "." + parts[1] + "." + Jose.base64url(malleableSig);
        Mandate replayedMalleable = new Mandate(Mandate.VERSION, "mnd-r2-new", Mandate.CHECKOUT, "shopper", cart,
                "merchant-1", Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, malleableJwt), Mandate.ISSUED, NOW);
        var opts = Mandates.VerificationOptions.STRICT.withSeenMandateIds(Mandates.replayKeys(m1));
        assertThat(Mandates.verifyStrict(replayedMalleable, trust, opts, NOW).reason()).contains("replayed");

        // C-02: Hyphen prefix collision ("org-attacker" impersonating "org") is blocked; "#" rotation works
        KeyPair orgV1 = Jose.generateEd25519();
        KeyPair orgV2 = Jose.generateEd25519();
        KeyPair attacker = Jose.generateEd25519();
        KeyPair rogueKey = Jose.generateP256();
        Map<String, PublicKey> flatTrust = Map.of(
                "org#v1", orgV1.getPublic(),
                "org#v2", orgV2.getPublic(),
                "org-attacker", attacker.getPublic());
        PeerKeyBinding forgedPrefix = PeerKeyBinding.issue("b-prefix", "org", "merchant", "m-evil",
                Jose.toJwk((ECPublicKey) rogueKey.getPublic(), "m-evil"),
                NOW, NOW.plusSeconds(3600), "org-attacker", attacker.getPrivate());
        assertThat(PeerKeyBinding.verify(forgedPrefix, flatTrust, "org", "merchant", NOW.plusSeconds(10)).valid()).isFalse();
        PeerKeyBinding validRotated = PeerKeyBinding.issue("b-v2", "org", "merchant", "m-v2",
                Jose.toJwk((ECPublicKey) rogueKey.getPublic(), "m-v2"),
                NOW, NOW.plusSeconds(3600), "org#v2", orgV2.getPrivate());
        assertThat(PeerKeyBinding.verify(validRotated, flatTrust, "org", "merchant", NOW.plusSeconds(10)).valid()).isTrue();
        assertThat(PeerKeyBinding.verifyScoped(validRotated,
                Map.of("org", Map.of("org#v2", orgV2.getPublic())), "org", "merchant", NOW.plusSeconds(10)).valid()).isTrue();

        // C-03: Checkout JWT omitting line_items or null quantity is rejected in STRICT
        String noLineItemsCheckout = Jose.sign(Map.of("kid", "merchant-1"),
                Map.of("id", "chk-noli", "currency", "USD", "total", 500, "exp", NOW.plusSeconds(300).getEpochSecond()),
                merchant.getPrivate());
        String noLiIssuer = Jose.sign(Map.of("kid", "user-1"),
                Map.of("vct", Mandates.VCT_CHECKOUT, "checkout_jwt", noLineItemsCheckout,
                        "checkout_hash", Jose.digest(noLineItemsCheckout), "exp", NOW.plusSeconds(300).getEpochSecond()),
                user.getPrivate());
        Mandate noLiMandate = new Mandate(Mandate.VERSION, "mnd-noli", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, noLiIssuer), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(noLiMandate, trust, NOW).reason()).contains("line_items");

        // H-01 / H-02 / H-03 / H-04: JSON null claim does not NPE; bad nbf does not throw DateTimeException; dup JSON key rejected
        Map<String, Object> nullClaimPayload = new LinkedHashMap<>();
        nullClaimPayload.put("vct", Mandates.VCT_CHECKOUT);
        nullClaimPayload.put("meta", null);
        String nullClaimJwt = Jose.sign(Map.of("kid", "user-1"), nullClaimPayload, user.getPrivate());
        assertThat(Jose.parse(nullClaimJwt).payload().containsKey("meta")).isTrue();

        String badNbfJwt = Jose.signEd25519(Map.of("kid", "mkt-1", "typ", "entitlement+jwt"),
                Map.of("vct", Entitlements.VCT_ENTITLEMENT, "max_replicas", 1, "nbf", Long.MAX_VALUE, "exp", Long.MAX_VALUE),
                orgV1.getPrivate());
        assertThat(Entitlements.verifyJwt(badNbfJwt, Map.of("mkt-1", orgV1.getPublic()), "buyer", "sha256:a", 1, NOW).valid())
                .isFalse();

        String dupHeader = Jose.base64url("{\"alg\":\"EdDSA\",\"kid\":\"k\"}".getBytes(StandardCharsets.UTF_8));
        String dupPayload = Jose.base64url("{\"amount\":1,\"amount\":999}".getBytes(StandardCharsets.UTF_8));
        String dupSig = Jose.base64url(new byte[64]);
        assertThatThrownBy(() -> Jose.parse(dupHeader + "." + dupPayload + "." + dupSig))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void round2LedgerHardeningFixesPartialRefundClawbackIdempotencyAndListenerIsolation() {
        InMemoryBillingLedger ledger = new InMemoryBillingLedger();
        AtomicInteger secondListenerCalls = new AtomicInteger();
        ledger.addListener(e -> { throw new RuntimeException("boom"); });
        ledger.addListener(e -> secondListenerCalls.incrementAndGet());

        ledger.credit("buyer", 10_000L, "USD", "dep-r2", "seed", NOW);
        assertThat(secondListenerCalls.get()).isEqualTo(1);

        // C-05: Blank providerId + 5% platform fee -> 10% partial refund claws back 5 (10% of 50), NOT 50 (100%)
        BillingEvent platOnly = new BillingEvent(BillingEvent.VERSION, "ev-plat-only", BillingEvent.CATEGORY_DEPLOYMENT,
                BillingEvent.ACTION_DEPLOY_START, "buyer", "   ", "dep-1", "wf-r2",
                BillingEvent.UNIT_FLAT, 1L, "USD", 1_000L, Map.of(), NOW);
        ledger.recordCharge(platOnly, 1_000L, "platform", 500);
        assertThat(ledger.balance("platform", "USD").available()).isEqualTo(50L);

        ledger.refund("ev-plat-only", "ref-10pct", 100L, "10% partial", NOW.plusSeconds(5));
        assertThat(ledger.balance("platform", "USD").available()).isEqualTo(45L);
        assertThat(ledger.entries().stream().anyMatch(e -> LedgerEntry.KIND_CLAWBACK.equals(e.entryKind()))).isTrue();

        // C-07: Idempotency conflicts on recordCharge, captureHold, and refund fail closed
        assertThatThrownBy(() -> ledger.recordCharge(platOnly, 999L, "platform", 500))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> ledger.refund("ev-other", "ref-10pct", 100L, "wrong orig", NOW.plusSeconds(6)))
                .isInstanceOf(IllegalStateException.class);

        // H-11: Caller charge whose eventId ends with ":clawback" is NOT dropped from correlation statement
        BillingEvent tricky = new BillingEvent(BillingEvent.VERSION, "ev:clawback", BillingEvent.CATEGORY_TASK,
                BillingEvent.ACTION_TASK_COMPLETED, "buyer", "seller", "t-1", "wf-claw",
                BillingEvent.UNIT_TASK, 1L, "USD", 300L, Map.of(), NOW.plusSeconds(10));
        ledger.recordCharge(tricky, 300L, "platform", 0);
        assertThat(ledger.statementByCorrelation("wf-claw", "USD", NOW.plusSeconds(15)).totalCharged()).isEqualTo(300L);
        assertThat(ledger.findCharge("ev:clawback")).isPresent();
    }
}
