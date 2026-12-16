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

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical CBOR settlement or refund receipt carried in the {@code commerce} space, linking a settled {@link Order}
 * and {@link Mandate} to the processor settlement reference and any multi-party payout {@code splits}.
 */
public record Receipt(
        int schemaVersion,
        String id,
        String orderId,
        String mandateId,
        String processor,
        String settlementRef,
        long amount,
        String currency,
        String status,
        Map<String, Long> splits,
        Instant at) {

    public static final int VERSION = 1;
    public static final String SETTLED = "settled";
    public static final String REFUNDED = "refunded";
    public static final String PARTIALLY_REFUNDED = "partially_refunded";
    public static final String FAILED = "failed";
    public static final List<String> STATUSES = List.of(SETTLED, REFUNDED, PARTIALLY_REFUNDED, FAILED);

    public Receipt {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("receipt id must not be blank");
        }
        orderId = orderId == null ? "" : orderId;
        mandateId = mandateId == null ? "" : mandateId;
        processor = processor == null ? "" : processor;
        settlementRef = settlementRef == null ? "" : settlementRef;
        if (amount < 0) {
            throw new IllegalArgumentException("amount must not be negative: " + amount);
        }
        Objects.requireNonNull(currency, "currency");
        if (currency.length() != 3 || !currency.chars().allMatch(c -> c >= 'A' && c <= 'Z')) {
            throw new IllegalArgumentException("currency must be an uppercase 3-letter ISO 4217 code: " + currency);
        }
        if (!STATUSES.contains(status)) {
            throw new IllegalArgumentException("status must be one of " + STATUSES + ": " + status);
        }
        splits = splits == null ? Map.of() : Map.copyOf(splits);
        long splitTotal = 0L;
        for (Map.Entry<String, Long> entry : splits.entrySet()) {
            if (entry.getValue() == null || entry.getValue() < 0) {
                throw new IllegalArgumentException("split amount for " + entry.getKey() + " must not be negative");
            }
            splitTotal = Math.addExact(splitTotal, entry.getValue());
        }
        if (splitTotal > amount) {
            throw new IllegalArgumentException("splits total " + splitTotal + " exceeds receipt amount " + amount);
        }
        Objects.requireNonNull(at, "at");
    }
}
