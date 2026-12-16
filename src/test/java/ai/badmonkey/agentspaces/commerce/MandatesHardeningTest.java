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

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies Phase 0 hardening fixes (C-01 through C-06): role-separated TrustSet, required exp/nbf,
 * checkout_jwt cart/currency/expiry/counterparty binding, mandatory checkoutJwt on payment mandates,
 * mandatory kb+jwt when cnf.jwk is present, open-mandate ceiling & merchant bounds, replay detection,
 * and Ed25519 (EdDSA / OKP JWK) interoperability.
 */
class MandatesHardeningTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");

    @Test
    void strictVerificationClosesAllSixCryptoGaps() {
        KeyPair userKey = Jose.generateP256();
        KeyPair merchantKey = Jose.generateP256();
        KeyPair paymentKey = Jose.generateP256();
        KeyPair holderKey = Jose.generateP256();

        Mandates.TrustSet trust = new Mandates.TrustSet(
                Map.of("user-1", userKey.getPublic()),
                Map.of("merchant-1", merchantKey.getPublic()),
                Map.of("payment-1", paymentKey.getPublic()));

        Cart cart = new Cart(List.of(new Cart.Item("agent-a", "Analyst Agent", 1, 5000)), 5000, "USD");
        String checkoutJwt = Jose.sign(
                Map.of("kid", "merchant-1"),
                Map.of("id", "chk-1", "currency", "USD",
                        "totals", List.of(Map.of("type", "total", "amount", 5000)),
                        "line_items", List.of(Map.of("sku", "agent-a", "quantity", 1, "unit_price", 5000)),
                        "exp", NOW.plusSeconds(600).getEpochSecond()),
                merchantKey.getPrivate());

        // Valid closed checkout mandate with cnf.jwk + kb+jwt
        Map<String, Object> cnf = Map.of("jwk", Jose.toJwk((ECPublicKey) holderKey.getPublic(), "holder-1"));
        Map<String, Object> checkoutClaims = new LinkedHashMap<>();
        checkoutClaims.put("vct", Mandates.VCT_CHECKOUT);
        checkoutClaims.put("checkout_jwt", checkoutJwt);
        checkoutClaims.put("checkout_hash", Jose.digest(checkoutJwt));
        checkoutClaims.put("cnf", cnf);
        checkoutClaims.put("nbf", NOW.minusSeconds(10).getEpochSecond());
        checkoutClaims.put("exp", NOW.plusSeconds(600).getEpochSecond());
        String issuerJwt = Jose.sign(Map.of("kid", "user-1", "typ", "dc+sd-jwt"), checkoutClaims, userKey.getPrivate());
        String kbJwt = Jose.sign(
                Map.of("kid", "holder-1", "typ", "kb+jwt"),
                Map.of("sd_hash", Jose.digest(issuerJwt + "~"), "aud", "merchant-1", "exp", NOW.plusSeconds(300).getEpochSecond()),
                holderKey.getPrivate());

        Mandate validCheckout = new Mandate(Mandate.VERSION, "mnd-strict-1", Mandate.CHECKOUT, "shopper", cart,
                "merchant-1", new Basis("apr-1", ""),
                Map.of(Mandate.ISSUER_SIGNED_JWT, issuerJwt, Mandate.KB_JWT, kbJwt), Mandate.ISSUED, NOW);

        assertThat(Mandates.verifyStrict(validCheckout, trust,
                Mandates.VerificationOptions.STRICT.withExpectedAudience("merchant-1"), NOW).valid()).isTrue();

        // C-01: Missing exp rejected
        Map<String, Object> noExpClaims = new LinkedHashMap<>(checkoutClaims);
        noExpClaims.remove("exp");
        noExpClaims.remove("cnf");
        String noExpJwt = Jose.sign(Map.of("kid", "user-1"), noExpClaims, userKey.getPrivate());
        Mandate noExp = new Mandate(Mandate.VERSION, "mnd-noexp", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, noExpJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(noExp, trust, NOW).reason()).contains("no exp");

        // C-02: Mismatched checkout_jwt total rejected (signed $1 checkout wrapped in $50 cart!)
        String cheapCheckout = Jose.sign(
                Map.of("kid", "merchant-1"),
                Map.of("id", "chk-cheap", "currency", "USD",
                        "totals", List.of(Map.of("type", "total", "amount", 100)),
                        "line_items", List.of(Map.of("sku", "agent-a", "quantity", 1, "unit_price", 100)),
                        "exp", NOW.plusSeconds(600).getEpochSecond()),
                merchantKey.getPrivate());
        Map<String, Object> mismatchedClaims = new LinkedHashMap<>();
        mismatchedClaims.put("vct", Mandates.VCT_CHECKOUT);
        mismatchedClaims.put("checkout_jwt", cheapCheckout);
        mismatchedClaims.put("checkout_hash", Jose.digest(cheapCheckout));
        mismatchedClaims.put("exp", NOW.plusSeconds(600).getEpochSecond());
        Mandate mismatched = new Mandate(Mandate.VERSION, "mnd-mismatch", Mandate.CHECKOUT, "shopper", cart,
                "merchant-1", Basis.NONE,
                Map.of(Mandate.ISSUER_SIGNED_JWT, Jose.sign(Map.of("kid", "user-1"), mismatchedClaims, userKey.getPrivate())),
                Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(mismatched, trust, NOW).reason()).contains("does not match cart total");

        // C-03: Closed payment mandate omitting CHECKOUT_JWT rejected
        Map<String, Object> payClaims = new LinkedHashMap<>();
        payClaims.put("vct", Mandates.VCT_PAYMENT);
        payClaims.put("transaction_id", Jose.digest(checkoutJwt));
        payClaims.put("payment_amount", Map.of("amount", 5000, "currency", "USD"));
        payClaims.put("payee", "merchant-1");
        payClaims.put("exp", NOW.plusSeconds(600).getEpochSecond());
        String payJwt = Jose.sign(Map.of("kid", "payment-1"), payClaims, paymentKey.getPrivate());
        Mandate missingCheckoutOnPay = new Mandate(Mandate.VERSION, "mnd-pay-nochk", Mandate.PAYMENT, "payment",
                cart, "merchant-1", Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, payJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(missingCheckoutOnPay, trust, NOW).reason()).contains("no checkoutJwt");

        // Valid strict closed payment mandate with CHECKOUT_JWT passes
        Mandate validPay = new Mandate(Mandate.VERSION, "mnd-pay-ok", Mandate.PAYMENT, "payment",
                cart, "merchant-1", Basis.NONE,
                Map.of(Mandate.ISSUER_SIGNED_JWT, payJwt, Mandate.CHECKOUT_JWT, checkoutJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(validPay, trust, NOW).valid()).isTrue();

        // C-04: Stripping kbJwt when cnf.jwk exists is rejected
        Mandate strippedKb = new Mandate(Mandate.VERSION, "mnd-nokb", Mandate.CHECKOUT, "shopper", cart, "merchant-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, issuerJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(strippedKb, trust, NOW).reason()).contains("kbJwt is absent");

        // C-05: Role-separated TrustSet blocks a trusted merchant from forging a user checkout mandate
        String merchantForgedUser = Jose.sign(Map.of("kid", "merchant-1"), mismatchedClaims, merchantKey.getPrivate());
        Mandate forgedRole = new Mandate(Mandate.VERSION, "mnd-role-forge", Mandate.CHECKOUT, "shopper", cart,
                "merchant-1", Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, merchantForgedUser), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(forgedRole, trust, NOW).reason()).contains("not trusted");

        // Replay detection blocks seen mandate id
        assertThat(Mandates.verifyStrict(validCheckout, trust,
                Mandates.VerificationOptions.STRICT.withSeenMandateIds(Set.of("mnd-strict-1")), NOW).reason())
                .contains("replayed");
    }

    @Test
    void openMandateBoundsAndEd25519SigningWorkEndToEnd() {
        KeyPair paymentEd = Jose.generateEd25519();
        Map<String, Object> okpJwk = Jose.toOkpJwk((EdECPublicKey) paymentEd.getPublic(), "peer-pay-ed");
        assertThat(Jose.fromOkpJwk(okpJwk)).isEqualTo(paymentEd.getPublic());
        assertThat(Jose.jwkThumbprint(okpJwk)).isNotBlank();

        Mandates.TrustSet trust = new Mandates.TrustSet(Map.of(), Map.of(), Map.of("peer-pay-ed", paymentEd.getPublic()));
        Map<String, Object> openClaims = new LinkedHashMap<>();
        openClaims.put("vct", Mandates.VCT_PAYMENT_OPEN);
        openClaims.put("max_amount", 1000L);
        openClaims.put("currency", "USD");
        openClaims.put("allowed_merchants", List.of("org-seller-1", "org-seller-2"));
        openClaims.put("exp", NOW.plusSeconds(600).getEpochSecond());
        String openJwt = Jose.sign(Map.of("kid", "peer-pay-ed"), openClaims, paymentEd.getPrivate());

        // Within ceiling + allowed merchant => passes
        Cart okCart = new Cart(List.of(new Cart.Item("t-1", "Task", 1, 750)), 750, "USD");
        Mandate ok = new Mandate(Mandate.VERSION, "mnd-open-ok", Mandate.PAYMENT, "payment", okCart, "org-seller-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, openJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(ok, trust, NOW).valid()).isTrue();

        // Over ceiling => rejected
        Cart overCart = new Cart(List.of(new Cart.Item("t-2", "Big task", 1, 1500)), 1500, "USD");
        Mandate over = new Mandate(Mandate.VERSION, "mnd-open-over", Mandate.PAYMENT, "payment", overCart, "org-seller-1",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, openJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(over, trust, NOW).reason()).contains("exceeds open mandate max_amount");

        // Disallowed merchant => rejected
        Mandate badMerch = new Mandate(Mandate.VERSION, "mnd-open-merch", Mandate.PAYMENT, "payment", okCart, "org-rogue",
                Basis.NONE, Map.of(Mandate.ISSUER_SIGNED_JWT, openJwt), Mandate.ISSUED, NOW);
        assertThat(Mandates.verifyStrict(badMerch, trust, NOW).reason()).contains("allowed_merchants");
    }
}
