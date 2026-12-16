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

import java.util.Map;
import java.util.Objects;

/**
 * Caller-supplied context passed to {@link DeploymentBillingCallback} hooks.
 *
 * @param eventId       unique idempotency key for this lifecycle callback
 * @param deploymentId  deployed agent, card, or workload identifier
 * @param accountId     payer account (tenant or buyer org)
 * @param providerId    host operator or payee account (optional; empty for platform-only charges)
 * @param correlationId parent workflow, group, or order identifier (optional)
 * @param tier          rate tier (e.g. {@code standard}, {@code gpu})
 * @param replicas      active or requested replica count (at least 1 for running/requested deployments, 0 allowed on stop)
 * @param currency      3-letter uppercase ISO 4217 currency code
 * @param metadata      optional key/value tags
 */
public record DeploymentContext(
        String eventId,
        String deploymentId,
        String accountId,
        String providerId,
        String correlationId,
        String tier,
        int replicas,
        String currency,
        Map<String, String> metadata) {

    public DeploymentContext {
        Objects.requireNonNull(eventId, "eventId");
        if (eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must not be blank");
        }
        Objects.requireNonNull(deploymentId, "deploymentId");
        if (deploymentId.isBlank()) {
            throw new IllegalArgumentException("deploymentId must not be blank");
        }
        Objects.requireNonNull(accountId, "accountId");
        if (accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be blank");
        }
        providerId = providerId == null || providerId.isBlank() ? "" : providerId;
        correlationId = correlationId == null || correlationId.isBlank() ? "" : correlationId;
        tier = (tier == null || tier.isBlank()) ? RateCard.DEFAULT_TIER : tier;
        if (replicas < 0) {
            throw new IllegalArgumentException("replicas must not be negative: " + replicas);
        }
        BillingEvent.validateCurrency(currency);
        metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
    }
}
