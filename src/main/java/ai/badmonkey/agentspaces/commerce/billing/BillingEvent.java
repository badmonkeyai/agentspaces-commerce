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
 * A canonical billing event reported by a deployment host, agent runtime, or paid workflow.
 *
 * <p>{@code id} is the idempotency key for accounting. {@code quantity} is expressed in whole {@code unit}s,
 * and {@code unitPrice} (in ISO 4217 minor units) overrides the {@link RateCard} when non-negative; set
 * {@code unitPrice} to {@link #RATE_FROM_CARD} ({@code -1}) to price from the rate card.
 */
public record BillingEvent(
        int schemaVersion,
        String id,
        String category,
        String action,
        String accountId,
        String providerId,
        String subjectId,
        String correlationId,
        String unit,
        long quantity,
        String currency,
        long unitPrice,
        Map<String, String> metadata,
        Instant at) {

    public static final int VERSION = 1;
    public static final long RATE_FROM_CARD = -1L;

    public static final String CATEGORY_DEPLOYMENT = "deployment";
    public static final String CATEGORY_RUNTIME_COMPUTE = "runtime_compute";
    public static final String CATEGORY_TASK = "task";
    public static final String CATEGORY_WORKFLOW = "workflow";
    public static final List<String> CATEGORIES = List.of(
            CATEGORY_DEPLOYMENT, CATEGORY_RUNTIME_COMPUTE, CATEGORY_TASK, CATEGORY_WORKFLOW);

    public static final String ACTION_DEPLOY_REQUEST = "deploy_request";
    public static final String ACTION_DEPLOY_START = "deploy_start";
    public static final String ACTION_DEPLOY_SCALE = "deploy_scale";
    public static final String ACTION_DEPLOY_ACTIVE = "deploy_active";
    public static final String ACTION_DEPLOY_STOP = "deploy_stop";
    public static final String ACTION_COMPUTE_USAGE = "compute_usage";
    public static final String ACTION_INVOCATION = "invocation";
    public static final String ACTION_TASK_STARTED = "task_started";
    public static final String ACTION_TASK_COMPLETED = "task_completed";
    public static final String ACTION_TASK_FAILED = "task_failed";
    public static final String ACTION_WORKFLOW_OPENED = "workflow_opened";
    public static final String ACTION_WORKFLOW_CLOSED = "workflow_closed";
    public static final List<String> ACTIONS = List.of(
            ACTION_DEPLOY_REQUEST, ACTION_DEPLOY_START, ACTION_DEPLOY_SCALE, ACTION_DEPLOY_ACTIVE, ACTION_DEPLOY_STOP,
            ACTION_COMPUTE_USAGE, ACTION_INVOCATION, ACTION_TASK_STARTED, ACTION_TASK_COMPLETED, ACTION_TASK_FAILED,
            ACTION_WORKFLOW_OPENED, ACTION_WORKFLOW_CLOSED);

    public static final String UNIT_REPLICA_SECOND = "replica_second";
    public static final String UNIT_REPLICA_HOUR = "replica_hour";
    public static final String UNIT_CPU_MILLISECOND = "cpu_millisecond";
    public static final String UNIT_MEMORY_MB_SECOND = "memory_mb_second";
    public static final String UNIT_GPU_SECOND = "gpu_second";
    public static final String UNIT_TOKEN = "token";
    public static final String UNIT_INVOCATION = "invocation";
    public static final String UNIT_TASK = "task";
    public static final String UNIT_BYTE = "byte";
    public static final String UNIT_FLAT = "flat";
    public static final List<String> UNITS = List.of(
            UNIT_REPLICA_SECOND, UNIT_REPLICA_HOUR, UNIT_CPU_MILLISECOND, UNIT_MEMORY_MB_SECOND,
            UNIT_GPU_SECOND, UNIT_TOKEN, UNIT_INVOCATION, UNIT_TASK, UNIT_BYTE, UNIT_FLAT);

    public BillingEvent {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("event id must not be blank");
        }
        if (!CATEGORIES.contains(category)) {
            throw new IllegalArgumentException("category must be one of " + CATEGORIES + ": " + category);
        }
        if (!ACTIONS.contains(action)) {
            throw new IllegalArgumentException("action must be one of " + ACTIONS + ": " + action);
        }
        Objects.requireNonNull(accountId, "accountId");
        if (accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be blank");
        }
        providerId = providerId == null || providerId.isBlank() ? "" : providerId;
        Objects.requireNonNull(subjectId, "subjectId");
        if (subjectId.isBlank()) {
            throw new IllegalArgumentException("subjectId must not be blank");
        }
        correlationId = correlationId == null || correlationId.isBlank() ? "" : correlationId;
        if (!UNITS.contains(unit)) {
            throw new IllegalArgumentException("unit must be one of " + UNITS + ": " + unit);
        }
        if (quantity < 0) {
            throw new IllegalArgumentException("quantity must not be negative: " + quantity);
        }
        validateCurrency(currency);
        if (unitPrice < RATE_FROM_CARD) {
            throw new IllegalArgumentException("unitPrice must be >= -1: " + unitPrice);
        }
        metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
        Objects.requireNonNull(at, "at");
    }

    static void validateCurrency(String currency) {
        Objects.requireNonNull(currency, "currency");
        if (currency.length() != 3 || !currency.chars().allMatch(c -> c >= 'A' && c <= 'Z')) {
            throw new IllegalArgumentException("currency must be an uppercase 3-letter ISO 4217 code: " + currency);
        }
    }
}
