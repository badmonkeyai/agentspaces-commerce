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

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure stateless issuance and cryptographic verification of commercial {@link Entitlement} records.
 *
 * <p>Supports both ES256 (P-256) and EdDSA (Ed25519) signing keys via {@link Jose}, with no policy or network I/O.
 */
public final class Entitlements {

    public static final String VCT_ENTITLEMENT = "agentspaces.entitlement.1";

    public record Verdict(boolean valid, String reason, String issuer) {
        static Verdict no(String reason) {
            return new Verdict(false, reason, "");
        }
    }

    private Entitlements() {
    }

    /** Signs and constructs an {@link Entitlement} whose embedded JWT binds every commercial term cryptographically. */
    public static Entitlement issue(
            String id,
            String artifactDigest,
            String buyerId,
            String sellerId,
            String licenseKind,
            int maxReplicas,
            Instant validFrom,
            Instant validUntil,
            String issuerKid,
            PrivateKey signingKey,
            Instant at) {
        Objects.requireNonNull(signingKey, "signingKey");
        Objects.requireNonNull(issuerKid, "issuerKid");
        if (issuerKid.isBlank()) {
            throw new IllegalArgumentException("issuerKid must not be blank");
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("vct", VCT_ENTITLEMENT);
        claims.put("entitlement_id", id);
        claims.put("artifact_digest", artifactDigest);
        claims.put("buyer_id", buyerId);
        claims.put("seller_id", sellerId == null ? "" : sellerId);
        claims.put("license_kind", licenseKind);
        claims.put("max_replicas", maxReplicas);
        claims.put("nbf", validFrom.getEpochSecond());
        claims.put("exp", validUntil.getEpochSecond());
        claims.put("iat", at.getEpochSecond());
        String jwt = Jose.sign(Map.of("kid", issuerKid, "typ", "entitlement+jwt"), claims, signingKey);
        return new Entitlement(Entitlement.VERSION, id, artifactDigest, buyerId, sellerId, licenseKind,
                maxReplicas, validFrom, validUntil, issuerKid, Map.of(Entitlement.JWT_KEY, jwt), at);
    }

    /**
     * Verifies an {@link Entitlement}'s signature, issuer trust, time window, buyer binding, artifact digest binding,
     * and requested replica count.
     */
    public static Verdict verify(
            Entitlement entitlement,
            Map<String, PublicKey> trustedIssuers,
            String expectedBuyerId,
            String expectedArtifactDigest,
            int requestedReplicas,
            Instant now) {
        Objects.requireNonNull(entitlement, "entitlement");
        Objects.requireNonNull(trustedIssuers, "trustedIssuers");
        Objects.requireNonNull(now, "now");

        Object compactObj = entitlement.credential().get(Entitlement.JWT_KEY);
        if (compactObj == null || String.valueOf(compactObj).isBlank()) {
            return Verdict.no("entitlement carries no signed jwt");
        }
        Jose.Jwt jwt;
        try {
            jwt = Jose.parse(String.valueOf(compactObj));
        } catch (IllegalArgumentException e) {
            return Verdict.no("entitlement jwt does not parse: " + e.getMessage());
        }
        String kid = jwt.kid();
        if (!"entitlement+jwt".equals(jwt.typ())) {
            return Verdict.no("unexpected entitlement jwt typ: " + jwt.typ());
        }
        if (!entitlement.issuerKid().isBlank() && !entitlement.issuerKid().equals(kid)) {
            return Verdict.no("entitlement issuerKid does not match jwt kid");
        }
        PublicKey issuerKey = trustedIssuers.get(kid);
        if (issuerKey == null) {
            return Verdict.no("entitlement issuer " + (kid.isBlank() ? "(no kid)" : kid) + " is not trusted");
        }
        if (!Jose.verify(jwt, issuerKey)) {
            return Verdict.no("entitlement jwt signature does not verify under " + kid);
        }
        if (!VCT_ENTITLEMENT.equals(jwt.payload().get("vct"))) {
            return Verdict.no("unexpected entitlement vct: " + jwt.payload().get("vct"));
        }
        if (!entitlement.id().equals(jwt.payload().get("entitlement_id"))
                || !entitlement.artifactDigest().equals(jwt.payload().get("artifact_digest"))
                || !entitlement.buyerId().equals(jwt.payload().get("buyer_id"))
                || !entitlement.sellerId().equals(jwt.payload().get("seller_id"))
                || !entitlement.licenseKind().equals(jwt.payload().get("license_kind"))) {
            return Verdict.no("entitlement record fields do not match signed jwt claims");
        }
        Long maxReplicas = Mandates.asExactLong(jwt.payload().get("max_replicas"));
        if (maxReplicas == null || maxReplicas != entitlement.maxReplicas()) {
            return Verdict.no("entitlement max_replicas does not match signed jwt");
        }
        Long exp = Mandates.asExactLong(jwt.payload().get("exp"));
        Long nbf = Mandates.asExactLong(jwt.payload().get("nbf"));
        if (exp == null || nbf == null) {
            return Verdict.no("entitlement jwt must carry integral nbf and exp");
        }
        if (nbf != entitlement.validFrom().getEpochSecond() || exp != entitlement.validUntil().getEpochSecond()) {
            return Verdict.no("entitlement validity window does not match signed jwt nbf/exp");
        }
        if (now.getEpochSecond() < nbf || now.isBefore(entitlement.validFrom())) {
            return Verdict.no("entitlement is not yet valid");
        }
        if (now.getEpochSecond() > exp || now.isAfter(entitlement.validUntil())) {
            return Verdict.no("entitlement expired");
        }
        if (expectedBuyerId != null && !expectedBuyerId.isBlank() && !expectedBuyerId.equals(entitlement.buyerId())) {
            return Verdict.no("entitlement buyer " + entitlement.buyerId() + " does not match " + expectedBuyerId);
        }
        if (expectedArtifactDigest != null && !expectedArtifactDigest.isBlank()
                && !expectedArtifactDigest.equals(entitlement.artifactDigest())) {
            return Verdict.no("entitlement artifact digest does not match requested artifact");
        }
        if (requestedReplicas < 1 || requestedReplicas > entitlement.maxReplicas()) {
            return Verdict.no("requested replicas " + requestedReplicas + " exceeds maxReplicas " + entitlement.maxReplicas());
        }
        return new Verdict(true, "ok", kid);
    }

    /**
     * Statelessly parses and verifies a raw compact {@code entitlement+jwt} without needing an external record store.
     */
    public static Verdict verifyJwt(
            String compactJwt,
            Map<String, PublicKey> trustedIssuers,
            String expectedBuyerId,
            String expectedArtifactDigest,
            int requestedReplicas,
            Instant now) {
        if (compactJwt == null || compactJwt.isBlank()) {
            return Verdict.no("missing entitlement jwt");
        }
        Objects.requireNonNull(trustedIssuers, "trustedIssuers");
        Objects.requireNonNull(now, "now");
        Jose.Jwt jwt;
        try {
            jwt = Jose.parse(compactJwt);
        } catch (IllegalArgumentException e) {
            return Verdict.no("entitlement jwt does not parse: " + e.getMessage());
        }
        if (!"entitlement+jwt".equals(jwt.typ())) {
            return Verdict.no("unexpected entitlement jwt typ: " + jwt.typ());
        }
        String kid = jwt.kid();
        PublicKey issuerKey = trustedIssuers.get(kid);
        if (issuerKey == null) {
            return Verdict.no("entitlement issuer " + (kid.isBlank() ? "(no kid)" : kid) + " is not trusted");
        }
        if (!Jose.verify(jwt, issuerKey)) {
            return Verdict.no("entitlement jwt signature does not verify under " + kid);
        }
        Long maxReplicas = Mandates.asExactLong(jwt.payload().get("max_replicas"));
        Long nbf = Mandates.asExactLong(jwt.payload().get("nbf"));
        Long exp = Mandates.asExactLong(jwt.payload().get("exp"));
        Long iat = Mandates.asExactLong(jwt.payload().get("iat"));
        if (maxReplicas == null || nbf == null || exp == null || maxReplicas < 1 || maxReplicas > Integer.MAX_VALUE) {
            return Verdict.no("entitlement jwt missing integral max_replicas, nbf, or exp");
        }
        try {
            Entitlement reconstructed = new Entitlement(
                    Entitlement.VERSION,
                    String.valueOf(jwt.payload().getOrDefault("entitlement_id", "")),
                    String.valueOf(jwt.payload().getOrDefault("artifact_digest", "")),
                    String.valueOf(jwt.payload().getOrDefault("buyer_id", "")),
                    String.valueOf(jwt.payload().getOrDefault("seller_id", "")),
                    String.valueOf(jwt.payload().getOrDefault("license_kind", "")),
                    maxReplicas.intValue(),
                    Instant.ofEpochSecond(nbf),
                    Instant.ofEpochSecond(exp),
                    kid,
                    Map.of(Entitlement.JWT_KEY, compactJwt),
                    Instant.ofEpochSecond(iat != null ? iat : nbf));
            return verify(reconstructed, trustedIssuers, expectedBuyerId, expectedArtifactDigest, requestedReplicas, now);
        } catch (IllegalArgumentException | DateTimeException e) {
            return Verdict.no("entitlement jwt claims invalid: " + e.getMessage());
        }
    }
}
