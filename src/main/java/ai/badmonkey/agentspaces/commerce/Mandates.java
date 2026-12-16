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

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The verification of a mandate's credential chain, with no policy in it and no network: the issuer-signed JWT is
 * an ES256 or EdDSA JWT whose {@code kid} names a trusted issuer; its {@code vct} is one of the AP2 types; it has not
 * expired; a closed checkout mandate's {@code checkout_hash} is the base64url SHA-256 of the merchant-signed
 * {@code checkout_jwt} it carries, and that JWT verifies under a trusted merchant; a closed payment mandate's
 * {@code transaction_id} is the same digest of the checkout JWT the credential carries; a key-binding JWT verifies
 * under the {@code cnf.jwk} key of the issuer-signed payload and its {@code sd_hash} is the digest of the
 * presentation.
 *
 * <p>Prefer {@link #verifyStrict(Mandate, TrustSet, VerificationOptions, Instant)} for production deployments: it
 * separates trust maps by role (preventing merchant/user/payment key confusion), requires {@code exp} and enforces
 * {@code nbf}, binds {@code checkout_jwt} totals/currency/expiry/counterparty to {@link Mandate#cart()}, requires
 * {@code checkoutJwt} on closed payment mandates, forbids stripping {@code kbJwt} when {@code cnf.jwk} is present,
 * and enforces open-mandate spending ceilings and merchant allowlists.
 */
public final class Mandates {

    public static final String VCT_CHECKOUT = "mandate.checkout.1";
    public static final String VCT_CHECKOUT_OPEN = "mandate.checkout.open.1";
    public static final String VCT_PAYMENT = "mandate.payment.1";
    public static final String VCT_PAYMENT_OPEN = "mandate.payment.open.1";
    public static final List<String> VCTS = List.of(VCT_CHECKOUT, VCT_CHECKOUT_OPEN, VCT_PAYMENT, VCT_PAYMENT_OPEN);

    /** The outcome: valid or not, why, and the issuer's {@code kid} when one signed. */
    public record Verdict(boolean valid, String reason, String issuer) {
        static Verdict no(String reason) {
            return new Verdict(false, reason, "");
        }
    }

    /**
     * Role-separated trusted public keys by {@code kid}, preventing cross-role forgery (e.g. a trusted merchant
     * signing a user checkout mandate or payment mandate).
     */
    public record TrustSet(
            Map<String, PublicKey> users,
            Map<String, PublicKey> merchants,
            Map<String, PublicKey> paymentIssuers) {

        public TrustSet {
            users = users == null ? Map.of() : Map.copyOf(users);
            merchants = merchants == null ? Map.of() : Map.copyOf(merchants);
            paymentIssuers = paymentIssuers == null ? Map.of() : Map.copyOf(paymentIssuers);
        }

        /** Wraps a legacy flat map across all three roles (only for backwards-compatible callers). */
        public static TrustSet flat(Map<String, PublicKey> trustedIssuers) {
            Map<String, PublicKey> copy = trustedIssuers == null ? Map.of() : Map.copyOf(trustedIssuers);
            return new TrustSet(copy, copy, copy);
        }
    }

    /**
     * Strictness and replay-check options for {@link #verifyStrict(Mandate, TrustSet, VerificationOptions, Instant)}.
     */
    public record VerificationOptions(
            boolean requireExp,
            boolean requireKeyBindingWhenCnfPresent,
            boolean requireKbJwtTyp,
            boolean requireCheckoutJwtOnPayment,
            boolean bindCheckoutCartAndCounterparty,
            boolean enforceOpenMandateBounds,
            String expectedAudience,
            Set<String> seenMandateIds) {

        /** Production fail-closed verification profile closing C-01 through C-06. */
        public static final VerificationOptions STRICT = new VerificationOptions(
                true, true, true, true, true, true, "", Set.of());

        /** Legacy 0.6.0 compatibility profile used by the 3-argument {@link #verify(Mandate, Map, Instant)}. */
        public static final VerificationOptions COMPAT = new VerificationOptions(
                false, false, false, false, false, false, "", Set.of());

        public VerificationOptions {
            expectedAudience = expectedAudience == null ? "" : expectedAudience;
            seenMandateIds = seenMandateIds == null ? Set.of() : seenMandateIds;
        }

        public VerificationOptions withExpectedAudience(String audience) {
            return new VerificationOptions(requireExp, requireKeyBindingWhenCnfPresent, requireKbJwtTyp,
                    requireCheckoutJwtOnPayment, bindCheckoutCartAndCounterparty, enforceOpenMandateBounds,
                    audience, seenMandateIds);
        }

        public VerificationOptions withSeenMandateIds(Set<String> seen) {
            return new VerificationOptions(requireExp, requireKeyBindingWhenCnfPresent, requireKbJwtTyp,
                    requireCheckoutJwtOnPayment, bindCheckoutCartAndCounterparty, enforceOpenMandateBounds,
                    expectedAudience, seen);
        }
    }

    private static final Set<String> NON_CHECKOUT_TYPS = Set.of(
            "kb+jwt", "x402+jwt", "entitlement+jwt", "usage-attestation+jwt", "peer-key-binding+jwt", "dispute-ballot+jwt");

    private Mandates() {
    }

    /**
     * Returns the canonical replay-tracking keys for {@code mandate}: {@code mandate.id()}, the full credential
     * digest, the signing-input digest (invariant to ECDSA high-S/low-S malleability), and any {@code jti}.
     */
    public static Set<String> replayKeys(Mandate mandate) {
        Objects.requireNonNull(mandate, "mandate");
        Set<String> keys = new LinkedHashSet<>();
        keys.add(mandate.id());
        Object compact = mandate.credential().get(Mandate.ISSUER_SIGNED_JWT);
        if (compact != null && !String.valueOf(compact).isBlank()) {
            String compactStr = String.valueOf(compact);
            keys.add(Jose.digest(compactStr));
            try {
                Jose.Jwt jwt = Jose.parse(compactStr);
                keys.add(Jose.digest(new String(jwt.signingInput(), StandardCharsets.US_ASCII)));
                Object jti = jwt.payload().get("jti");
                if (jti instanceof String s && !s.isBlank()) {
                    keys.add(s);
                }
            } catch (IllegalArgumentException ignored) {
                // caller still gets mandate.id() and raw credential digest
            }
        }
        return Set.copyOf(keys);
    }

    /**
     * Backwards-compatible verification using a flat trust map and {@link VerificationOptions#COMPAT}.
     * Prefer {@link #verifyStrict(Mandate, TrustSet, Instant)} for new callers.
     */
    public static Verdict verify(Mandate mandate, Map<String, PublicKey> trustedIssuers, Instant now) {
        return verifyStrict(mandate, TrustSet.flat(trustedIssuers), VerificationOptions.COMPAT, now);
    }

    /** Strict production verification with role-separated {@link TrustSet} and {@link VerificationOptions#STRICT}. */
    public static Verdict verifyStrict(Mandate mandate, TrustSet trust, Instant now) {
        return verifyStrict(mandate, trust, VerificationOptions.STRICT, now);
    }

    /**
     * Full cryptographic and structural verification of a mandate under a role-separated {@link TrustSet} and
     * configurable {@link VerificationOptions}.
     */
    public static Verdict verifyStrict(Mandate mandate, TrustSet trust, VerificationOptions options, Instant now) {
        Objects.requireNonNull(mandate, "mandate");
        Objects.requireNonNull(trust, "trust");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(now, "now");

        if (options.seenMandateIds().contains(mandate.id())) {
            return Verdict.no("mandate " + mandate.id() + " was already replayed");
        }
        long itemsTotal;
        try {
            itemsTotal = mandate.cart().itemsTotal();
        } catch (ArithmeticException overflow) {
            return Verdict.no("the cart's items total overflows");
        }
        if (itemsTotal != mandate.cart().total()) {
            return Verdict.no("the cart's total " + mandate.cart().total() + " is not its items' " + itemsTotal);
        }
        Object compact = mandate.credential().get(Mandate.ISSUER_SIGNED_JWT);
        if (compact == null || String.valueOf(compact).isBlank()) {
            return Verdict.no("the credential carries no issuer-signed JWT");
        }
        String compactStr = String.valueOf(compact);
        String credentialDigest = Jose.digest(compactStr);
        if (options.seenMandateIds().contains(credentialDigest)) {
            return Verdict.no("mandate credential " + credentialDigest + " was already replayed");
        }
        Jose.Jwt jwt;
        try {
            jwt = Jose.parse(compactStr);
        } catch (IllegalArgumentException e) {
            return Verdict.no("the issuer-signed JWT does not parse: " + e.getMessage());
        }
        String signingInputDigest = Jose.digest(new String(jwt.signingInput(), StandardCharsets.US_ASCII));
        if (options.seenMandateIds().contains(signingInputDigest)) {
            return Verdict.no("mandate signing input " + signingInputDigest + " was already replayed");
        }
        Object jtiObj = jwt.payload().get("jti");
        if (jtiObj != null && options.seenMandateIds().contains(String.valueOf(jtiObj))) {
            return Verdict.no("mandate jti " + jtiObj + " was already replayed");
        }
        String vct = String.valueOf(jwt.payload().get("vct"));
        if (!VCTS.contains(vct)) {
            return Verdict.no("the credential's vct " + vct + " is not an AP2 mandate type");
        }
        boolean checkoutKind = Mandate.CHECKOUT.equals(mandate.kind());
        if (checkoutKind && !vct.startsWith("mandate.checkout") || !checkoutKind && !vct.startsWith("mandate.payment")) {
            return Verdict.no("a " + mandate.kind() + " mandate carries a " + vct + " credential");
        }

        Map<String, PublicKey> issuerKeys = checkoutKind ? trust.users() : trust.paymentIssuers();
        PublicKey issuer = issuerKeys.get(jwt.kid());
        if (issuer == null) {
            return Verdict.no("the issuer " + (jwt.kid().isBlank() ? "(no kid)" : jwt.kid()) + " is not trusted");
        }
        if (!Jose.verify(jwt, issuer)) {
            return Verdict.no("the issuer-signed JWT's signature does not verify under " + jwt.kid());
        }

        Verdict timeCheck = checkTimeBounds(jwt.payload(), "the credential", options.requireExp(), now);
        if (!timeCheck.valid()) {
            return timeCheck;
        }

        if (VCT_CHECKOUT.equals(vct)) {
            Object checkoutJwt = jwt.payload().get("checkout_jwt");
            if (checkoutJwt == null || String.valueOf(checkoutJwt).isBlank()) {
                return Verdict.no("the closed checkout mandate carries no checkout_jwt");
            }
            String checkoutCompact = String.valueOf(checkoutJwt);
            if (!Jose.digest(checkoutCompact).equals(String.valueOf(jwt.payload().get("checkout_hash")))) {
                return Verdict.no("checkout_hash is not the digest of checkout_jwt");
            }
            Verdict merchant = verifyCheckoutJwt(checkoutCompact, trust.merchants(), mandate, options, now);
            if (!merchant.valid()) {
                return merchant;
            }
        }
        if (VCT_PAYMENT.equals(vct)) {
            Object checkoutJwt = mandate.credential().get(Mandate.CHECKOUT_JWT);
            if (checkoutJwt == null || String.valueOf(checkoutJwt).isBlank()) {
                if (options.requireCheckoutJwtOnPayment()) {
                    return Verdict.no("the closed payment mandate carries no checkoutJwt");
                }
            } else {
                String checkoutCompact = String.valueOf(checkoutJwt);
                if (!Jose.digest(checkoutCompact).equals(String.valueOf(jwt.payload().get("transaction_id")))) {
                    return Verdict.no("transaction_id is not the digest of the checkout JWT the credential carries");
                }
                if (options.bindCheckoutCartAndCounterparty()) {
                    Verdict merchant = verifyCheckoutJwt(checkoutCompact, trust.merchants(), mandate, options, now);
                    if (!merchant.valid()) {
                        return merchant;
                    }
                }
            }
            Long paid = asExactLong(jwt.payload().get("payment_amount") instanceof Map<?, ?> amtMap ? amtMap.get("amount") : null);
            Object payCur = jwt.payload().get("payment_amount") instanceof Map<?, ?> amtMap ? amtMap.get("currency") : null;
            if (paid == null || paid != mandate.cart().total() || !mandate.cart().currency().equals(payCur)) {
                return Verdict.no("payment_amount is not the cart's total and currency");
            }
            if (options.bindCheckoutCartAndCounterparty()) {
                if (mandate.counterparty().isBlank()) {
                    return Verdict.no("payment mandate requires a non-blank counterparty");
                }
                Object payee = jwt.payload().get("payee");
                if (payee == null || String.valueOf(payee).isBlank()) {
                    return Verdict.no("payment mandate requires a payee claim matching counterparty");
                }
                if (!mandate.counterparty().equals(String.valueOf(payee))) {
                    return Verdict.no("payment mandate payee " + payee + " does not match counterparty " + mandate.counterparty());
                }
            }
        }
        if (options.enforceOpenMandateBounds() && (VCT_CHECKOUT_OPEN.equals(vct) || VCT_PAYMENT_OPEN.equals(vct))) {
            Verdict openCheck = verifyOpenMandateBounds(jwt.payload(), mandate);
            if (!openCheck.valid()) {
                return openCheck;
            }
        }

        boolean hasCnfJwk = jwt.payload().get("cnf") instanceof Map<?, ?> cnf && cnf.get("jwk") instanceof Map<?, ?>;
        Object kb = mandate.credential().get(Mandate.KB_JWT);
        if (kb == null || String.valueOf(kb).isBlank()) {
            if (hasCnfJwk && options.requireKeyBindingWhenCnfPresent()) {
                return Verdict.no("the issuer-signed JWT carries cnf.jwk but kbJwt is absent");
            }
        } else {
            Verdict bound = verifyKeyBinding(String.valueOf(kb), jwt, mandate, options, now);
            if (!bound.valid()) {
                return bound;
            }
        }
        return new Verdict(true, "ok", jwt.kid());
    }

    static Verdict verifyCheckoutJwt(String compact, Map<String, PublicKey> trustedMerchants, Mandate mandate,
                                     VerificationOptions options, Instant now) {
        Jose.Jwt checkout;
        try {
            checkout = Jose.parse(compact);
        } catch (IllegalArgumentException e) {
            return Verdict.no("checkout_jwt does not parse: " + e.getMessage());
        }
        PublicKey merchant = trustedMerchants.get(checkout.kid());
        if (merchant == null) {
            return Verdict.no("the checkout's merchant " + checkout.kid() + " is not trusted");
        }
        if (!Jose.verify(checkout, merchant)) {
            return Verdict.no("checkout_jwt's signature does not verify under " + checkout.kid());
        }
        if (NON_CHECKOUT_TYPS.contains(checkout.typ())) {
            return Verdict.no("checkout_jwt has disallowed protocol typ: " + checkout.typ());
        }
        Object checkoutVct = checkout.payload().get("vct");
        if (checkoutVct instanceof String vctStr && (VCTS.contains(vctStr)
                || Entitlements.VCT_ENTITLEMENT.equals(vctStr)
                || UsageAttestations.VCT_USAGE_ATTESTATION.equals(vctStr)
                || PeerKeyBinding.VCT_PEER_KEY_BINDING.equals(vctStr))) {
            return Verdict.no("checkout_jwt has disallowed protocol vct: " + vctStr);
        }
        if (options.bindCheckoutCartAndCounterparty() && mandate != null) {
            Object expiresAt = checkout.payload().get("expires_at");
            boolean hasValidExpiresAt = false;
            if (expiresAt != null) {
                if (!(expiresAt instanceof String s) || s.isBlank()) {
                    return Verdict.no("checkout_jwt expires_at must be an ISO-8601 string");
                }
                try {
                    if (now.isAfter(Instant.parse(s))) {
                        return Verdict.no("checkout_jwt expired at " + s);
                    }
                    hasValidExpiresAt = true;
                } catch (Exception ignored) {
                    return Verdict.no("checkout_jwt expires_at does not parse: " + s);
                }
            }
            Verdict timeCheck = checkTimeBounds(checkout.payload(), "checkout_jwt",
                    options.requireExp() && !hasValidExpiresAt, now);
            if (!timeCheck.valid()) {
                return timeCheck;
            }
            Object currency = checkout.payload().get("currency");
            if (!mandate.cart().currency().equals(currency)) {
                return Verdict.no("checkout_jwt currency " + currency + " does not match cart currency " + mandate.cart().currency());
            }
            Long checkoutTotal = extractCheckoutTotal(checkout.payload());
            if (checkoutTotal == null || checkoutTotal != mandate.cart().total()) {
                return Verdict.no("checkout_jwt total " + checkoutTotal + " does not match cart total " + mandate.cart().total());
            }
            if (!mandate.cart().items().isEmpty()) {
                Object rawLineItems = checkout.payload().get("line_items");
                if (!(rawLineItems instanceof List<?> lineItems)) {
                    return Verdict.no("checkout_jwt must include line_items matching cart items");
                }
                if (lineItems.size() != mandate.cart().items().size()) {
                    return Verdict.no("checkout_jwt line_items count does not match cart items");
                }
                for (int i = 0; i < lineItems.size(); i++) {
                    Cart.Item cartItem = mandate.cart().items().get(i);
                    if (!(lineItems.get(i) instanceof Map<?, ?> m)) {
                        return Verdict.no("checkout_jwt line_items entry " + i + " is not an object");
                    }
                    Object skuObj = m.get("sku") != null ? m.get("sku") : m.get("id");
                    if (!(skuObj instanceof String skuStr)) {
                        return Verdict.no("checkout_jwt line_items[" + i + "] missing string sku/id");
                    }
                    Long qty = asExactLong(m.get("quantity"));
                    Object priceObj = m.get("unit_price") != null ? m.get("unit_price") : m.get("unitPrice");
                    Long price = asExactLong(priceObj);
                    if (!cartItem.sku().equals(skuStr)
                            || qty == null || qty != cartItem.quantity()
                            || price == null || price != cartItem.unitPrice()) {
                        return Verdict.no("checkout_jwt line_items[" + i + "] does not match cart item " + cartItem.sku());
                    }
                }
            }
            String cp = mandate.counterparty();
            if (cp.isBlank()) {
                return Verdict.no("checkout mandate requires a non-blank counterparty matching merchant kid");
            }
            if (!cp.equals(checkout.kid())) {
                return Verdict.no("checkout_jwt merchant " + checkout.kid() + " does not match counterparty " + cp);
            }
        }
        return new Verdict(true, "ok", checkout.kid());
    }

    static Verdict verifyOpenMandateBounds(Map<String, Object> payload, Mandate mandate) {
        Long maxAmount = asExactLong(payload.get("max_amount"));
        if (maxAmount == null || maxAmount < 0) {
            return Verdict.no("open mandate requires a non-negative integral max_amount");
        }
        if (mandate.cart().total() > maxAmount) {
            return Verdict.no("cart total " + mandate.cart().total() + " exceeds open mandate max_amount " + maxAmount);
        }
        Object cur = payload.get("currency");
        if (!mandate.cart().currency().equals(cur)) {
            return Verdict.no("open mandate currency " + cur + " does not match cart currency " + mandate.cart().currency());
        }
        if (payload.containsKey("payee")) {
            Object payeeObj = payload.get("payee");
            if (!(payeeObj instanceof String payeeStr) || payeeStr.isBlank() || !payeeStr.equals(mandate.counterparty())) {
                return Verdict.no("open mandate payee " + payeeObj + " does not match counterparty " + mandate.counterparty());
            }
        }
        if (payload.containsKey("allowed_merchants")) {
            Object allowed = payload.get("allowed_merchants");
            if (!(allowed instanceof Collection<?> list) || list.isEmpty()) {
                return Verdict.no("open mandate allowed_merchants is empty or invalid");
            }
            boolean matched = false;
            for (Object entry : list) {
                if (!(entry instanceof String s) || s.isBlank()) {
                    return Verdict.no("open mandate allowed_merchants contains non-string or blank entry");
                }
                if (s.equals(mandate.counterparty())) {
                    matched = true;
                }
            }
            if (mandate.counterparty().isBlank() || !matched) {
                return Verdict.no("counterparty " + mandate.counterparty() + " is not in open mandate allowed_merchants");
            }
        }
        return new Verdict(true, "ok", "");
    }

    static Verdict verifyKeyBinding(String compact, Jose.Jwt issuerSigned, Mandate mandate,
                                    VerificationOptions options, Instant now) {
        Jose.Jwt kb;
        try {
            kb = Jose.parse(compact);
        } catch (IllegalArgumentException e) {
            return Verdict.no("the key-binding JWT does not parse: " + e.getMessage());
        }
        if (options.requireKbJwtTyp() && !"kb+jwt".equals(kb.typ())) {
            return Verdict.no("the key-binding JWT typ must be kb+jwt, got " + kb.typ());
        }
        if (!(issuerSigned.payload().get("cnf") instanceof Map<?, ?> cnf) || !(cnf.get("jwk") instanceof Map<?, ?> jwk)) {
            return Verdict.no("the issuer-signed JWT carries no cnf.jwk for the key binding");
        }
        PublicKey holder;
        try {
            Map<String, Object> jwkMap = new java.util.LinkedHashMap<>();
            for (var entry : jwk.entrySet()) {
                if (entry.getKey() instanceof String k) {
                    jwkMap.put(k, entry.getValue());
                }
            }
            holder = Jose.fromAnyJwk(jwkMap);
        } catch (IllegalArgumentException e) {
            return Verdict.no("cnf.jwk: " + e.getMessage());
        }
        if (!Jose.verify(kb, holder)) {
            return Verdict.no("the key-binding JWT does not verify under cnf.jwk");
        }
        if (!options.expectedAudience().isBlank()) {
            Object audObj = kb.payload().get("aud");
            boolean audMatch = false;
            if (audObj instanceof String s) {
                audMatch = options.expectedAudience().equals(s);
            } else if (audObj instanceof Collection<?> audList) {
                for (Object item : audList) {
                    if (item instanceof String s && options.expectedAudience().equals(s)) {
                        audMatch = true;
                        break;
                    }
                }
            }
            if (!audMatch) {
                return Verdict.no("the key-binding JWT aud does not match " + options.expectedAudience());
            }
        }
        Verdict kbTime = checkTimeBounds(kb.payload(), "the key-binding JWT", options.requireExp(), now);
        if (!kbTime.valid()) {
            return kbTime;
        }
        if (kb.payload().containsKey("iat")) {
            Long iat = asExactLong(kb.payload().get("iat"));
            if (iat == null) {
                return Verdict.no("the key-binding JWT has a non-integral iat claim");
            }
            if (iat < Instant.MIN.getEpochSecond() || iat > Instant.MAX.getEpochSecond()
                    || now.isBefore(Instant.ofEpochSecond(iat))) {
                return Verdict.no("the key-binding JWT iat is in the future or out of range");
            }
        }
        StringBuilder presentation = new StringBuilder(issuerSigned.compact()).append('~');
        if (mandate.credential().get(Mandate.DISCLOSURES) instanceof List<?> ds) {
            for (Object d : ds) {
                presentation.append(d).append('~');
            }
        }
        if (!Jose.digest(presentation.toString()).equals(String.valueOf(kb.payload().get("sd_hash")))) {
            return Verdict.no("sd_hash is not the digest of the presentation");
        }
        return new Verdict(true, "ok", issuerSigned.kid());
    }

    private static Verdict checkTimeBounds(Map<String, Object> payload, String label, boolean requireExp, Instant now) {
        Object expObj = payload.get("exp");
        if (expObj == null) {
            if (requireExp) {
                return Verdict.no(label + " carries no exp claim");
            }
        } else {
            Long exp = asExactLong(expObj);
            if (exp == null || exp < Instant.MIN.getEpochSecond() || exp > Instant.MAX.getEpochSecond()) {
                return Verdict.no(label + " has a non-integral or out-of-range exp claim");
            }
            Instant expInstant = Instant.ofEpochSecond(exp);
            if (now.isAfter(expInstant)) {
                return Verdict.no(label + " expired at " + expInstant);
            }
        }
        Object nbfObj = payload.get("nbf");
        if (nbfObj != null) {
            Long nbf = asExactLong(nbfObj);
            if (nbf == null || nbf < Instant.MIN.getEpochSecond() || nbf > Instant.MAX.getEpochSecond()) {
                return Verdict.no(label + " has a non-integral or out-of-range nbf claim");
            }
            Instant nbfInstant = Instant.ofEpochSecond(nbf);
            if (now.isBefore(nbfInstant)) {
                return Verdict.no(label + " is not valid before " + nbfInstant);
            }
        }
        return new Verdict(true, "ok", "");
    }

    private static Long extractCheckoutTotal(Map<String, Object> payload) {
        Long fromTotals = null;
        if (payload.get("totals") instanceof List<?> totals) {
            for (Object item : totals) {
                if (item instanceof Map<?, ?> m && "total".equals(m.get("type"))) {
                    Long candidate = asExactLong(m.get("amount"));
                    if (candidate == null) {
                        return null;
                    }
                    if (fromTotals != null && !fromTotals.equals(candidate)) {
                        return null; // conflicting duplicate "total" entries
                    }
                    fromTotals = candidate;
                }
            }
        }
        Long topLevel = payload.containsKey("total") ? asExactLong(payload.get("total")) : null;
        if (payload.containsKey("total") && topLevel == null) {
            return null;
        }
        if (fromTotals != null && topLevel != null && !fromTotals.equals(topLevel)) {
            return null; // conflicting totals array vs top-level total
        }
        return fromTotals != null ? fromTotals : topLevel;
    }

    public static Long asExactLong(Object value) {
        if (value instanceof Long l) {
            return l;
        }
        if (value instanceof Integer i) {
            return i.longValue();
        }
        if (value instanceof Short s) {
            return s.longValue();
        }
        if (value instanceof Byte b) {
            return b.longValue();
        }
        if (value instanceof java.math.BigInteger bi) {
            try {
                return bi.longValueExact();
            } catch (ArithmeticException e) {
                return null;
            }
        }
        return null;
    }
}
