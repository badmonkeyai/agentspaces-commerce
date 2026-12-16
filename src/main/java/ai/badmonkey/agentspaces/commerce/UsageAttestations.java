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
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure stateless signing and cryptographic verification of {@link UsageAttestation} records.
 *
 * <p>Supports both ES256 (P-256) and EdDSA (Ed25519) signing keys via {@link Jose}.
 */
public final class UsageAttestations {

    public static final String VCT_USAGE_ATTESTATION = "agentspaces.usage_attestation.1";

    public record Verdict(boolean valid, String reason, String issuer) {
        static Verdict no(String reason) {
            return new Verdict(false, reason, "");
        }
    }

    private UsageAttestations() {
    }

    /** Signs and constructs a {@link UsageAttestation} whose embedded JWT binds every metered field. */
    public static UsageAttestation sign(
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
            PrivateKey signingKey,
            Instant at) {
        Objects.requireNonNull(signingKey, "signingKey");
        Objects.requireNonNull(issuerKid, "issuerKid");
        if (issuerKid.isBlank()) {
            throw new IllegalArgumentException("issuerKid must not be blank");
        }
        String normalizedRunRoot = runRoot == null ? "" : runRoot;
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("vct", VCT_USAGE_ATTESTATION);
        claims.put("attestation_id", id);
        claims.put("kind", kind);
        claims.put("run_root", normalizedRunRoot);
        claims.put("subject_id", subjectId);
        claims.put("provider_id", providerId);
        claims.put("consumer_id", consumerId);
        claims.put("unit", unit);
        claims.put("quantity", quantity);
        claims.put("window_start", windowStart.getEpochSecond());
        claims.put("window_end", windowEnd.getEpochSecond());
        claims.put("iat", at.getEpochSecond());
        String jwt = Jose.sign(Map.of("kid", issuerKid, "typ", "usage-attestation+jwt"), claims, signingKey);
        return new UsageAttestation(
                UsageAttestation.VERSION,
                id,
                kind,
                normalizedRunRoot,
                subjectId,
                providerId,
                consumerId,
                unit,
                quantity,
                windowStart,
                windowEnd,
                issuerKid,
                Map.of(UsageAttestation.JWT_KEY, jwt),
                at);
    }

    /**
     * Verifies a {@link UsageAttestation} using a subject-scoped trust map ({@code providerId -> (kid -> PublicKey)}),
     * supporting arbitrary rotated {@code kid}s per provider without any flat-namespace prefix collision risk.
     */
    public static Verdict verifyScoped(
            UsageAttestation attestation,
            Map<String, Map<String, PublicKey>> trustedKeysByProvider,
            String expectedProviderId,
            String expectedConsumerId) {
        Objects.requireNonNull(attestation, "attestation");
        Objects.requireNonNull(trustedKeysByProvider, "trustedKeysByProvider");
        Map<String, PublicKey> keysForProvider = trustedKeysByProvider.get(attestation.providerId());
        return verifyWithResolver(attestation, kid -> keysForProvider == null ? null : keysForProvider.get(kid),
                expectedProviderId, expectedConsumerId);
    }

    /**
     * Verifies a {@link UsageAttestation}'s signature, trusted provider key, field bindings, and optional
     * expected consumer/provider identities.
     *
     * <p>For flat trust maps, {@code kid} must equal {@code attestation.providerId()} or use a fragment suffix
     * {@code providerId + "#" + keyVersion} (preventing prefix collisions such as {@code org} vs {@code org-attacker}).
     */
    public static Verdict verify(
            UsageAttestation attestation,
            Map<String, PublicKey> trustedProviders,
            String expectedProviderId,
            String expectedConsumerId) {
        Objects.requireNonNull(attestation, "attestation");
        Objects.requireNonNull(trustedProviders, "trustedProviders");
        return verifyWithResolver(attestation,
                kid -> resolveFlatSubjectKey(trustedProviders, kid, attestation.providerId()),
                expectedProviderId, expectedConsumerId);
    }

    private static Verdict verifyWithResolver(
            UsageAttestation attestation,
            java.util.function.Function<String, PublicKey> keyResolver,
            String expectedProviderId,
            String expectedConsumerId) {
        Object compactObj = attestation.credential().get(UsageAttestation.JWT_KEY);
        if (compactObj == null || String.valueOf(compactObj).isBlank()) {
            return Verdict.no("usage attestation carries no signed jwt");
        }
        Jose.Jwt jwt;
        try {
            jwt = Jose.parse(String.valueOf(compactObj));
        } catch (IllegalArgumentException e) {
            return Verdict.no("usage attestation jwt does not parse: " + e.getMessage());
        }
        String kid = jwt.kid();
        if (kid.isBlank()) {
            return Verdict.no("usage attestation jwt carries no kid");
        }
        if (!"usage-attestation+jwt".equals(jwt.typ())) {
            return Verdict.no("unexpected usage attestation jwt typ: " + jwt.typ());
        }
        if (!attestation.issuerKid().isBlank() && !attestation.issuerKid().equals(kid)) {
            return Verdict.no("usage attestation issuerKid does not match jwt kid");
        }
        PublicKey providerKey = keyResolver.apply(kid);
        if (providerKey == null) {
            return Verdict.no("usage attestation issuer " + kid
                    + " is not trusted for provider " + attestation.providerId());
        }
        if (!Jose.verify(jwt, providerKey)) {
            return Verdict.no("usage attestation signature does not verify under " + kid);
        }
        if (!VCT_USAGE_ATTESTATION.equals(jwt.payload().get("vct"))) {
            return Verdict.no("unexpected usage attestation vct: " + jwt.payload().get("vct"));
        }
        if (!attestation.id().equals(jwt.payload().get("attestation_id"))
                || !attestation.kind().equals(jwt.payload().get("kind"))
                || !attestation.runRoot().equals(jwt.payload().get("run_root"))
                || !attestation.subjectId().equals(jwt.payload().get("subject_id"))
                || !attestation.providerId().equals(jwt.payload().get("provider_id"))
                || !attestation.consumerId().equals(jwt.payload().get("consumer_id"))
                || !attestation.unit().equals(jwt.payload().get("unit"))) {
            return Verdict.no("usage attestation record fields do not match signed jwt claims");
        }
        Long qty = Mandates.asExactLong(jwt.payload().get("quantity"));
        if (qty == null || qty != attestation.quantity()) {
            return Verdict.no("usage attestation quantity does not match signed jwt");
        }
        Long ws = Mandates.asExactLong(jwt.payload().get("window_start"));
        Long we = Mandates.asExactLong(jwt.payload().get("window_end"));
        Long iat = Mandates.asExactLong(jwt.payload().get("iat"));
        if (ws == null || we == null || iat == null
                || ws != attestation.windowStart().getEpochSecond()
                || we != attestation.windowEnd().getEpochSecond()
                || iat != attestation.at().getEpochSecond()) {
            return Verdict.no("usage attestation window or iat does not match signed jwt");
        }
        if (expectedProviderId != null && !expectedProviderId.isBlank()
                && !expectedProviderId.equals(attestation.providerId())) {
            return Verdict.no("usage attestation provider " + attestation.providerId() + " does not match " + expectedProviderId);
        }
        if (expectedConsumerId != null && !expectedConsumerId.isBlank()
                && !expectedConsumerId.equals(attestation.consumerId())) {
            return Verdict.no("usage attestation consumer " + attestation.consumerId() + " does not match " + expectedConsumerId);
        }
        return new Verdict(true, "ok", kid);
    }

    static PublicKey resolveFlatSubjectKey(Map<String, PublicKey> trusted, String kid, String subject) {
        if (!isKidScopedToSubject(kid, subject)) {
            return null;
        }
        PublicKey exact = trusted.get(kid);
        if (exact != null) {
            return exact;
        }
        return trusted.get(subject);
    }

    static boolean isKidScopedToSubject(String kid, String subject) {
        if (kid == null || subject == null || kid.isBlank() || subject.isBlank() || subject.contains("#")) {
            return false;
        }
        return kid.equals(subject) || kid.startsWith(subject + "#");
    }
}
