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

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A canonical accounting statement summarizing billing activity for an account or correlation id (such as a workflow).
 */
public record BillingStatement(
        int schemaVersion,
        String subjectId,
        String currency,
        long totalCredited,
        long totalCharged,
        long totalHeld,
        long totalRefunded,
        long netDue,
        Map<String, Long> byCategory,
        List<LedgerEntry> entries,
        Instant periodStart,
        Instant periodEnd,
        Instant generatedAt) {

    public static final int VERSION = 1;

    public BillingStatement {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(subjectId, "subjectId");
        if (subjectId.isBlank()) {
            throw new IllegalArgumentException("subjectId must not be blank");
        }
        BillingEvent.validateCurrency(currency);
        if (totalCredited < 0 || totalCharged < 0 || totalHeld < 0 || totalRefunded < 0) {
            throw new IllegalArgumentException("statement totals must not be negative");
        }
        byCategory = byCategory == null ? Map.of() : Map.copyOf(byCategory);
        entries = entries == null ? List.of() : List.copyOf(entries);
        Objects.requireNonNull(periodStart, "periodStart");
        Objects.requireNonNull(periodEnd, "periodEnd");
        Objects.requireNonNull(generatedAt, "generatedAt");
    }
}
