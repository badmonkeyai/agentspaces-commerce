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
import java.util.Objects;

/**
 * An immutable accounting ledger entry in ISO 4217 minor units.
 */
public record LedgerEntry(
        int schemaVersion,
        String id,
        String eventId,
        String entryKind,
        String category,
        String accountId,
        String counterpartyId,
        String subjectId,
        String correlationId,
        long amount,
        String currency,
        String description,
        Instant at) {

    public static final int VERSION = 1;

    public static final String KIND_HOLD = "hold";
    public static final String KIND_CHARGE = "charge";
    public static final String KIND_CREDIT = "credit";
    public static final String KIND_RELEASE = "release";
    public static final String KIND_REFUND = "refund";
    public static final String KIND_SPLIT = "split";
    public static final String KIND_CLAWBACK = "clawback";
    public static final List<String> KINDS = List.of(
            KIND_HOLD, KIND_CHARGE, KIND_CREDIT, KIND_RELEASE, KIND_REFUND, KIND_SPLIT, KIND_CLAWBACK);

    public static final String CATEGORY_SETTLEMENT = "settlement";
    public static final List<String> CATEGORIES = List.of(
            BillingEvent.CATEGORY_DEPLOYMENT,
            BillingEvent.CATEGORY_RUNTIME_COMPUTE,
            BillingEvent.CATEGORY_TASK,
            BillingEvent.CATEGORY_WORKFLOW,
            CATEGORY_SETTLEMENT);

    public LedgerEntry {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("ledger entry id must not be blank");
        }
        Objects.requireNonNull(eventId, "eventId");
        if (eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must not be blank");
        }
        if (!KINDS.contains(entryKind)) {
            throw new IllegalArgumentException("entryKind must be one of " + KINDS + ": " + entryKind);
        }
        if (!CATEGORIES.contains(category)) {
            throw new IllegalArgumentException("category must be one of " + CATEGORIES + ": " + category);
        }
        Objects.requireNonNull(accountId, "accountId");
        if (accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be blank");
        }
        counterpartyId = counterpartyId == null ? "" : counterpartyId;
        subjectId = subjectId == null ? "" : subjectId;
        correlationId = correlationId == null ? "" : correlationId;
        if (amount < 0) {
            throw new IllegalArgumentException("amount must not be negative: " + amount);
        }
        BillingEvent.validateCurrency(currency);
        description = description == null ? "" : description;
        Objects.requireNonNull(at, "at");
    }
}
