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
 * Canonical CBOR signed usage attestation providing verifiable proof-of-hosting, proof-of-compute,
 * storage, or task-execution metering across organizational boundaries.
 *
 * <p>Verified statelessly by {@link UsageAttestations#verify}.
 */
public record UsageAttestation(
        int schemaVersion,
        String id,
        String kind,
        String runRoot,
        String subjectId,
        String providerId,
        String consumerId,
        String unit,
        long quantity,
        Instant windowStart,
        Instant windowEnd,
        String issuerKid,
        Map<String, Object> credential,
        Instant at) {

    public static final int VERSION = 1;
    public static final String KIND_DEPLOYMENT_UPTIME = "deployment_uptime";
    public static final String KIND_RUNTIME_COMPUTE = "runtime_compute";
    public static final String KIND_TASK_EXECUTION = "task_execution";
    public static final String KIND_STORAGE = "storage";
    public static final List<String> KINDS = List.of(
            KIND_DEPLOYMENT_UPTIME, KIND_RUNTIME_COMPUTE, KIND_TASK_EXECUTION, KIND_STORAGE);

    public static final String JWT_KEY = "jwt";

    public UsageAttestation {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("attestation id must not be blank");
        }
        if (!KINDS.contains(kind)) {
            throw new IllegalArgumentException("kind must be one of " + KINDS + ": " + kind);
        }
        runRoot = runRoot == null ? "" : runRoot;
        Objects.requireNonNull(subjectId, "subjectId");
        if (subjectId.isBlank()) {
            throw new IllegalArgumentException("subjectId must not be blank");
        }
        Objects.requireNonNull(providerId, "providerId");
        if (providerId.isBlank() || providerId.contains("#")) {
            throw new IllegalArgumentException("providerId must not be blank or contain '#'");
        }
        Objects.requireNonNull(consumerId, "consumerId");
        if (consumerId.isBlank()) {
            throw new IllegalArgumentException("consumerId must not be blank");
        }
        Objects.requireNonNull(unit, "unit");
        if (unit.isBlank()) {
            throw new IllegalArgumentException("unit must not be blank");
        }
        if (quantity < 0) {
            throw new IllegalArgumentException("quantity must not be negative: " + quantity);
        }
        Objects.requireNonNull(windowStart, "windowStart");
        Objects.requireNonNull(windowEnd, "windowEnd");
        if (windowEnd.isBefore(windowStart)) {
            throw new IllegalArgumentException("windowEnd must not precede windowStart");
        }
        issuerKid = issuerKid == null ? "" : issuerKid;
        credential = credential == null ? Map.of() : Map.copyOf(credential);
        Objects.requireNonNull(at, "at");
    }
}
