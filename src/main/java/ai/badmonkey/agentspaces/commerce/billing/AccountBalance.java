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

import java.util.Objects;

/**
 * Current balance snapshot for one {@code (accountId, currency)} pair in a {@link BillingLedger}.
 *
 * <p>{@code available} is {@code credited + refunded - charged - held + creditLimit} (clamped only by arithmetic,
 * never wrapped).
 */
public record AccountBalance(
        String accountId,
        String currency,
        long credited,
        long charged,
        long held,
        long refunded,
        long creditLimit,
        long available) {

    public AccountBalance {
        Objects.requireNonNull(accountId, "accountId");
        if (accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be blank");
        }
        BillingEvent.validateCurrency(currency);
        if (credited < 0 || charged < 0 || held < 0 || refunded < 0 || creditLimit < 0) {
            throw new IllegalArgumentException("balance accumulators must not be negative");
        }
    }
}
