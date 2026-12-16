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
 * Canonical CBOR commercial license entitlement granting a {@code buyerId} rights to fetch, import, or deploy a
 * specific content-addressed artifact ({@code artifactDigest}) up to {@code maxReplicas} within
 * {@code [validFrom, validUntil]}.
 *
 * <p>Verified statelessly by {@link Entitlements#verify}.
 */
public record Entitlement(
        int schemaVersion,
        String id,
        String artifactDigest,
        String buyerId,
        String sellerId,
        String licenseKind,
        int maxReplicas,
        Instant validFrom,
        Instant validUntil,
        String issuerKid,
        Map<String, Object> credential,
        Instant at) {

    public static final int VERSION = 1;
    public static final String LICENSE_PERPETUAL = "perpetual";
    public static final String LICENSE_RENTAL = "rental";
    public static final String LICENSE_SEAT = "seat";
    public static final String LICENSE_OPEN_SOURCE = "open_source";
    public static final List<String> LICENSE_KINDS = List.of(
            LICENSE_PERPETUAL, LICENSE_RENTAL, LICENSE_SEAT, LICENSE_OPEN_SOURCE);

    public static final String JWT_KEY = "jwt";

    public Entitlement {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("entitlement id must not be blank");
        }
        Objects.requireNonNull(artifactDigest, "artifactDigest");
        if (artifactDigest.isBlank()) {
            throw new IllegalArgumentException("artifactDigest must not be blank");
        }
        Objects.requireNonNull(buyerId, "buyerId");
        if (buyerId.isBlank()) {
            throw new IllegalArgumentException("buyerId must not be blank");
        }
        sellerId = sellerId == null ? "" : sellerId;
        if (!LICENSE_KINDS.contains(licenseKind)) {
            throw new IllegalArgumentException("licenseKind must be one of " + LICENSE_KINDS + ": " + licenseKind);
        }
        if (maxReplicas < 1) {
            throw new IllegalArgumentException("maxReplicas must be at least 1: " + maxReplicas);
        }
        Objects.requireNonNull(validFrom, "validFrom");
        Objects.requireNonNull(validUntil, "validUntil");
        if (validUntil.isBefore(validFrom)) {
            throw new IllegalArgumentException("validUntil must not precede validFrom");
        }
        issuerKid = issuerKid == null ? "" : issuerKid;
        credential = credential == null ? Map.of() : Map.copyOf(credential);
        Objects.requireNonNull(at, "at");
    }
}
