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

package ai.badmonkey.agentspaces.commerce.billing;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * A pricing schedule for deployment, runtime compute, task, and workflow billing.
 *
 * <p>Each {@link Rate} expresses {@code unitPrice} minor units per {@code perUnits} billable units (for example,
 * 500 cents per 3,600 {@code replica_second}s, or 15 cents per 1,000 {@code token}s), using overflow-safe ceiling
 * division and an optional {@code minimumCharge} floor when quantity is positive.
 */
public record RateCard(
        int schemaVersion,
        String id,
        String currency,
        List<Rate> rates,
        Instant effectiveFrom) {

    public static final int VERSION = 1;
    public static final String DEFAULT_TIER = "standard";

    /**
     * One pricing rule within a {@link RateCard}.
     *
     * @param category      one of {@link BillingEvent#CATEGORIES}
     * @param unit          one of {@link BillingEvent#UNITS}
     * @param tier          deployment or compute tier (e.g. {@code standard}, {@code gpu}); {@code ""} matches any tier
     * @param unitPrice     price in ISO 4217 minor units per {@code perUnits} units (non-negative)
     * @param perUnits      unit divisor (at least 1)
     * @param minimumCharge minimum charge in minor units whenever {@code quantity > 0} (non-negative)
     */
    public record Rate(
            String category,
            String unit,
            String tier,
            long unitPrice,
            long perUnits,
            long minimumCharge) {

        public Rate {
            if (!BillingEvent.CATEGORIES.contains(category)) {
                throw new IllegalArgumentException("category must be one of " + BillingEvent.CATEGORIES + ": " + category);
            }
            if (!BillingEvent.UNITS.contains(unit)) {
                throw new IllegalArgumentException("unit must be one of " + BillingEvent.UNITS + ": " + unit);
            }
            tier = tier == null ? "" : tier;
            if (unitPrice < 0) {
                throw new IllegalArgumentException("unitPrice must not be negative: " + unitPrice);
            }
            if (perUnits < 1) {
                throw new IllegalArgumentException("perUnits must be at least 1: " + perUnits);
            }
            if (minimumCharge < 0) {
                throw new IllegalArgumentException("minimumCharge must not be negative: " + minimumCharge);
            }
        }

        /** Computes the minor-unit charge for {@code quantity} units using ceiling division. */
        public long compute(long quantity) {
            if (quantity < 0) {
                throw new IllegalArgumentException("quantity must not be negative: " + quantity);
            }
            if (quantity == 0) {
                return 0L;
            }
            BigInteger numerator = BigInteger.valueOf(quantity).multiply(BigInteger.valueOf(unitPrice));
            BigInteger divisor = BigInteger.valueOf(perUnits);
            BigInteger[] qr = numerator.divideAndRemainder(divisor);
            BigInteger rounded = qr[1].signum() > 0 ? qr[0].add(BigInteger.ONE) : qr[0];
            long calculated = rounded.longValueExact();
            return Math.max(minimumCharge, calculated);
        }
    }

    public RateCard {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("rate card id must not be blank");
        }
        BillingEvent.validateCurrency(currency);
        rates = rates == null ? List.of() : List.copyOf(rates);
        Objects.requireNonNull(effectiveFrom, "effectiveFrom");
    }

    /** Finds the most specific matching rate: exact tier match first, then wildcard ({@code ""}) tier fallback. */
    public Optional<Rate> findRate(String category, String unit, String tier) {
        String wantedTier = tier == null ? "" : tier;
        Optional<Rate> wildcard = Optional.empty();
        for (Rate rate : rates) {
            if (rate.category().equals(category) && rate.unit().equals(unit)) {
                if (rate.tier().equals(wantedTier)) {
                    return Optional.of(rate);
                }
                if (rate.tier().isEmpty() && wildcard.isEmpty()) {
                    wildcard = Optional.of(rate);
                }
            }
        }
        return wildcard;
    }

    /** Quotes the minor-unit amount for {@code quantity} units under {@code (category, unit, tier)}. */
    public long quote(String category, String unit, String tier, long quantity) {
        Rate rate = findRate(category, unit, tier)
                .orElseThrow(() -> new IllegalArgumentException(
                        "no rate configured in " + id + " for category=" + category + ", unit=" + unit + ", tier=" + tier));
        return rate.compute(quantity);
    }

    /**
     * Quotes a {@link BillingEvent}, honoring its explicit {@link BillingEvent#unitPrice()} override when present
     * ({@code >= 0}) and otherwise resolving from this rate card using metadata key {@code "tier"}.
     */
    public long quote(BillingEvent event) {
        Objects.requireNonNull(event, "event");
        if (!currency.equals(event.currency())) {
            throw new IllegalArgumentException(
                    "currency mismatch: rate card is " + currency + " but event is " + event.currency());
        }
        if (event.unitPrice() >= 0) {
            return Math.multiplyExact(event.quantity(), event.unitPrice());
        }
        String tier = event.metadata().getOrDefault("tier", DEFAULT_TIER);
        return quote(event.category(), event.unit(), tier, event.quantity());
    }
}
