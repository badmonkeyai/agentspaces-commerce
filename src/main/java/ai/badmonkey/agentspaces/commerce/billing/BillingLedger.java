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
import java.util.Optional;

/**
 * Hold-aware, idempotent accounting ledger SPI for deployment, runtime compute, task, and workflow commerce.
 *
 * <p>All monetary amounts are expressed in ISO 4217 minor units and isolated strictly per {@code (accountId, currency)}.
 */
public interface BillingLedger {

    /** Credits funds (prepaid deposit or top-up) to {@code accountId}; idempotent by {@code refId}. */
    LedgerEntry credit(String accountId, long amount, String currency, String refId, String description, Instant at);

    /** Sets the post-paid credit limit (in minor units, >= 0) for {@code (accountId, currency)}. */
    void setCreditLimit(String accountId, String currency, long creditLimit);

    /**
     * Atomically reserves {@code amount} minor units on {@code accountId}; idempotent by {@code refId}.
     *
     * @return the hold's {@link LedgerEntry} whose {@link LedgerEntry#id()} is the {@code holdId}
     * @throws InsufficientFundsException if available balance + credit limit is below {@code amount}
     */
    LedgerEntry hold(String accountId, long amount, String currency, String category, String correlationId,
                     String subjectId, String refId, String description, Instant at);

    /**
     * Atomically settles an open hold for {@code actualAmount}, releasing any unspent remainder and crediting
     * optional provider and platform fee splits. Idempotent by {@code eventId}.
     */
    List<LedgerEntry> captureHold(String holdId, String eventId, long actualAmount, String category,
                                  String providerId, String platformAccountId, int platformFeeBps,
                                  String description, Instant at);

    /** Releases an open hold without charging; idempotent if the hold was already released. */
    LedgerEntry releaseHold(String holdId, String reason, Instant at);

    /**
     * Records a direct charge for {@code event} (no prior hold), crediting optional provider and platform fee splits.
     * Idempotent by {@link BillingEvent#id()}.
     */
    List<LedgerEntry> recordCharge(BillingEvent event, long amount, String platformAccountId, int platformFeeBps);

    /**
     * Refunds {@code amount} minor units against a prior charge identified by {@code originalEventId}.
     * Idempotent by {@code refundEventId}; refuses refunds exceeding the original charge.
     */
    LedgerEntry refund(String originalEventId, String refundEventId, long amount, String reason, Instant at);

    /** Returns the current balance snapshot for {@code (accountId, currency)}. */
    AccountBalance balance(String accountId, String currency);

    /** Builds a {@link BillingStatement} for {@code accountId} over {@code [from, to]} (inclusive). */
    BillingStatement statement(String accountId, String currency, Instant from, Instant to, Instant generatedAt);

    /** Builds a {@link BillingStatement} aggregating all entries matching {@code correlationId} and {@code currency}. */
    BillingStatement statementByCorrelation(String correlationId, String currency, Instant generatedAt);

    /** Returns all committed entries in commit order. */
    List<LedgerEntry> entries();

    /** Returns all committed entries matching {@code correlationId} in commit order. */
    List<LedgerEntry> entriesByCorrelation(String correlationId);

    /** Authoritative summary of a committed charge event, used for dispute and refund verification. */
    record ChargeSummary(String eventId, String accountId, String currency, long amount, long refunded) {}

    /** Looks up a committed charge by {@code eventId}, if recorded in this ledger. */
    default Optional<ChargeSummary> findCharge(String eventId) {
        return Optional.empty();
    }

    /** Registers a listener invoked whenever an entry is committed. */
    void addListener(BillingListener listener);
}
