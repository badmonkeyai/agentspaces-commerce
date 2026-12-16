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

/**
 * Thrown by a {@link BillingLedger} when an account lacks sufficient available balance and credit limit for a
 * requested hold or charge.
 */
public final class InsufficientFundsException extends RuntimeException {

    private final String accountId;
    private final String currency;
    private final long required;
    private final long available;

    public InsufficientFundsException(String accountId, String currency, long required, long available) {
        super("insufficient funds for account " + accountId + " (" + currency + "): required " + required
                + ", available " + available);
        this.accountId = accountId;
        this.currency = currency;
        this.required = required;
        this.available = available;
    }

    public String accountId() {
        return accountId;
    }

    public String currency() {
        return currency;
    }

    public long required() {
        return required;
    }

    public long available() {
        return available;
    }
}
