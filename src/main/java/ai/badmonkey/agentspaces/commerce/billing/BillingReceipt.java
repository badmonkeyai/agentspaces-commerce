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

import java.util.List;
import java.util.Objects;

/**
 * Outcome returned by a {@link DeploymentBillingCallback} or {@link RuntimeComputeBillingCallback}.
 */
public record BillingReceipt(
        boolean accepted,
        String holdId,
        long chargedAmount,
        String currency,
        String reason,
        List<LedgerEntry> entries) {

    public BillingReceipt {
        holdId = holdId == null ? "" : holdId;
        if (chargedAmount < 0) {
            throw new IllegalArgumentException("chargedAmount must not be negative: " + chargedAmount);
        }
        BillingEvent.validateCurrency(currency);
        reason = reason == null ? "" : reason;
        entries = entries == null ? List.of() : List.copyOf(entries);
    }

    public static BillingReceipt allowed(String holdId, long chargedAmount, String currency, List<LedgerEntry> entries) {
        return new BillingReceipt(true, holdId, chargedAmount, currency, "ok", entries);
    }

    public static BillingReceipt denied(String currency, String reason) {
        Objects.requireNonNull(reason, "reason");
        return new BillingReceipt(false, "", 0L, currency, reason, List.of());
    }
}
