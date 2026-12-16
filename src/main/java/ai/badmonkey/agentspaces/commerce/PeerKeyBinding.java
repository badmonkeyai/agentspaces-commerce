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
 * Cryptographic binding from an AgentSpaces peer identity ({@code peerId} / Ed25519 identity key) to a
 * commerce signing JWK (P-256 EC or Ed25519 OKP) and {@code role} ({@code merchant}, {@code shopper}, or
 * {@code payment}).
 *
 * <p>Prevents discovery advertisement spoofing: a peer reading {@code aspace:cap/commerce} can verify via
 * {@link #verify} that the advertised JWK's RFC 7638 thumbprint was attested by a trusted peer identity before
 * admitting the commerce key into {@link Mandates.TrustSet}.
 */
public record PeerKeyBinding(
        int schemaVersion,
        String id,
        String peerId,
        String role,
        String commerceKid,
        String jwkThumbprint,
        Map<String, Object> commerceJwk,
        Instant issuedAt,
        Instant expiresAt,
        String identityKid,
        String attestationJwt) {

    public static final int VERSION = 1;
    public static final String VCT_PEER_KEY_BINDING = "agentspaces.peer_key_binding.1";

    public record Verdict(boolean valid, String reason, String identityKid, PublicKey commerceKey) {
        static Verdict no(String reason) {
            return new Verdict(false, reason, "", null);
        }
    }

    public PeerKeyBinding {
        if (schemaVersion != VERSION) {
            throw new IllegalArgumentException("schemaVersion must be " + VERSION + ": " + schemaVersion);
        }
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("binding id must not be blank");
        }
        Objects.requireNonNull(peerId, "peerId");
        if (peerId.isBlank() || peerId.contains("#")) {
            throw new IllegalArgumentException("peerId must not be blank or contain '#'");
        }
        if (!Mandate.ROLES.contains(role)) {
            throw new IllegalArgumentException("role must be one of " + Mandate.ROLES + ": " + role);
        }
        Objects.requireNonNull(commerceKid, "commerceKid");
        if (commerceKid.isBlank()) {
            throw new IllegalArgumentException("commerceKid must not be blank");
        }
        Objects.requireNonNull(jwkThumbprint, "jwkThumbprint");
        if (jwkThumbprint.isBlank()) {
            throw new IllegalArgumentException("jwkThumbprint must not be blank");
        }
        Objects.requireNonNull(commerceJwk, "commerceJwk");
        commerceJwk = Map.copyOf(commerceJwk);
        Objects.requireNonNull(issuedAt, "issuedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        if (expiresAt.isBefore(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must not precede issuedAt");
        }
        identityKid = identityKid == null ? "" : identityKid;
        attestationJwt = attestationJwt == null ? "" : attestationJwt;
    }

    /** Signs a {@link PeerKeyBinding} attesting {@code commerceJwk} under the peer's identity key. */
    public static PeerKeyBinding issue(
            String id,
            String peerId,
            String role,
            String commerceKid,
            Map<String, Object> commerceJwk,
            Instant issuedAt,
            Instant expiresAt,
            String identityKid,
            PrivateKey identitySigningKey) {
        Objects.requireNonNull(identitySigningKey, "identitySigningKey");
        Objects.requireNonNull(identityKid, "identityKid");
        if (identityKid.isBlank()) {
            throw new IllegalArgumentException("identityKid must not be blank");
        }
        String thumbprint = Jose.jwkThumbprint(commerceJwk);
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("vct", VCT_PEER_KEY_BINDING);
        claims.put("binding_id", id);
        claims.put("peer_id", peerId);
        claims.put("role", role);
        claims.put("commerce_kid", commerceKid);
        claims.put("jwk_thumbprint", thumbprint);
        claims.put("iat", issuedAt.getEpochSecond());
        claims.put("exp", expiresAt.getEpochSecond());
        String jwt = Jose.sign(Map.of("kid", identityKid, "typ", "peer-key-binding+jwt"), claims, identitySigningKey);
        return new PeerKeyBinding(
                VERSION,
                id,
                peerId,
                role,
                commerceKid,
                thumbprint,
                commerceJwk,
                issuedAt,
                expiresAt,
                identityKid,
                jwt);
    }

    /**
     * Verifies this binding using a peer-scoped trust map ({@code peerId -> (kid -> PublicKey)}), supporting
     * arbitrary rotated keys per peer without flat-namespace prefix collisions.
     */
    public static Verdict verifyScoped(
            PeerKeyBinding binding,
            Map<String, Map<String, PublicKey>> trustedKeysByPeer,
            String expectedPeerId,
            String expectedRole,
            Instant now) {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(trustedKeysByPeer, "trustedKeysByPeer");
        Objects.requireNonNull(now, "now");
        Map<String, PublicKey> keysForPeer = trustedKeysByPeer.get(binding.peerId());
        return verifyWithResolver(binding, kid -> keysForPeer == null ? null : keysForPeer.get(kid),
                expectedPeerId, expectedRole, now);
    }

    /**
     * Verifies this binding's attestation signature, trusted peer identity, expiry, optional expected peer/role,
     * and that the embedded {@code commerceJwk} hashes to the signed RFC 7638 {@code jwkThumbprint}.
     */
    public static Verdict verify(
            PeerKeyBinding binding,
            Map<String, PublicKey> trustedIdentities,
            String expectedPeerId,
            String expectedRole,
            Instant now) {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(trustedIdentities, "trustedIdentities");
        Objects.requireNonNull(now, "now");
        return verifyWithResolver(binding,
                kid -> UsageAttestations.resolveFlatSubjectKey(trustedIdentities, kid, binding.peerId()),
                expectedPeerId, expectedRole, now);
    }

    private static Verdict verifyWithResolver(
            PeerKeyBinding binding,
            java.util.function.Function<String, PublicKey> keyResolver,
            String expectedPeerId,
            String expectedRole,
            Instant now) {
        if (binding.attestationJwt().isBlank()) {
            return Verdict.no("peer key binding carries no attestationJwt");
        }
        Jose.Jwt jwt;
        try {
            jwt = Jose.parse(binding.attestationJwt());
        } catch (IllegalArgumentException e) {
            return Verdict.no("peer key binding jwt does not parse: " + e.getMessage());
        }
        String kid = jwt.kid();
        if (kid.isBlank()) {
            return Verdict.no("peer key binding jwt carries no kid");
        }
        if (!"peer-key-binding+jwt".equals(jwt.typ())) {
            return Verdict.no("unexpected peer key binding jwt typ: " + jwt.typ());
        }
        if (!binding.identityKid().isBlank() && !binding.identityKid().equals(kid)) {
            return Verdict.no("peer key binding identityKid does not match jwt kid");
        }
        PublicKey identityKey = keyResolver.apply(kid);
        if (identityKey == null) {
            return Verdict.no("peer identity " + kid + " is not trusted for peerId " + binding.peerId());
        }
        if (!Jose.verify(jwt, identityKey)) {
            return Verdict.no("peer key binding signature does not verify under " + kid);
        }
        if (!VCT_PEER_KEY_BINDING.equals(jwt.payload().get("vct"))) {
            return Verdict.no("unexpected peer key binding vct: " + jwt.payload().get("vct"));
        }
        if (!binding.id().equals(jwt.payload().get("binding_id"))
                || !binding.peerId().equals(jwt.payload().get("peer_id"))
                || !binding.role().equals(jwt.payload().get("role"))
                || !binding.commerceKid().equals(jwt.payload().get("commerce_kid"))
                || !binding.jwkThumbprint().equals(jwt.payload().get("jwk_thumbprint"))) {
            return Verdict.no("peer key binding fields do not match signed jwt claims");
        }
        Long iat = Mandates.asExactLong(jwt.payload().get("iat"));
        Long exp = Mandates.asExactLong(jwt.payload().get("exp"));
        if (iat == null || exp == null) {
            return Verdict.no("peer key binding jwt must carry integral iat and exp");
        }
        if (iat != binding.issuedAt().getEpochSecond() || exp != binding.expiresAt().getEpochSecond()) {
            return Verdict.no("peer key binding issuedAt/expiresAt do not match signed jwt iat/exp");
        }
        if (now.getEpochSecond() < iat || now.isBefore(binding.issuedAt())) {
            return Verdict.no("peer key binding is not yet valid");
        }
        if (now.getEpochSecond() > exp || now.isAfter(binding.expiresAt())) {
            return Verdict.no("peer key binding expired");
        }
        if (expectedPeerId != null && !expectedPeerId.isBlank() && !expectedPeerId.equals(binding.peerId())) {
            return Verdict.no("peerId " + binding.peerId() + " does not match expected " + expectedPeerId);
        }
        if (expectedRole != null && !expectedRole.isBlank() && !expectedRole.equals(binding.role())) {
            return Verdict.no("role " + binding.role() + " does not match expected " + expectedRole);
        }
        Object jwkKid = binding.commerceJwk().get("kid");
        if (jwkKid != null && !String.valueOf(jwkKid).isBlank() && !binding.commerceKid().equals(String.valueOf(jwkKid))) {
            return Verdict.no("commerceJwk kid does not match commerceKid");
        }
        String computedThumbprint;
        PublicKey commerceKey;
        try {
            computedThumbprint = Jose.jwkThumbprint(binding.commerceJwk());
            commerceKey = Jose.fromAnyJwk(binding.commerceJwk());
        } catch (IllegalArgumentException e) {
            return Verdict.no("commerceJwk is invalid: " + e.getMessage());
        }
        if (!computedThumbprint.equals(binding.jwkThumbprint())) {
            return Verdict.no("commerceJwk thumbprint does not match attested jwkThumbprint");
        }
        return new Verdict(true, "ok", kid, commerceKey);
    }
}
