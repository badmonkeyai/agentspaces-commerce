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

import ai.badmonkey.agentspaces.common.codec.CborCodec;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Pins canonical CBOR vectors and tests signing/verification for UsageAttestation and PeerKeyBinding. */
class UsageAttestationAndPeerBindingTest {

    private static final CborCodec CODEC = CborCodec.defaultCodec();
    private static final Instant AT = Instant.parse("2026-12-15T12:00:00Z");

    @Test
    void usageAttestationAndPeerKeyBindingPinGoldenVectors() throws IOException {
        UsageAttestation usage = new UsageAttestation(
                UsageAttestation.VERSION,
                "att-1",
                UsageAttestation.KIND_DEPLOYMENT_UPTIME,
                "run:root-1",
                "deploy-agent-42",
                "host-provider-1",
                "org-buyer",
                "replica-seconds",
                3600L,
                AT.minusSeconds(3600),
                AT,
                "host-provider-1-ed",
                Map.of(UsageAttestation.JWT_KEY, "eyJ.u.s"),
                AT);

        Map<String, Object> fixedJwk = new LinkedHashMap<>();
        fixedJwk.put("kty", "OKP");
        fixedJwk.put("crv", "Ed25519");
        fixedJwk.put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        fixedJwk.put("kid", "merchant-key-1");
        fixedJwk.put("alg", "EdDSA");
        fixedJwk.put("use", "sig");

        PeerKeyBinding binding = new PeerKeyBinding(
                PeerKeyBinding.VERSION,
                "bind-1",
                "peer-merchant-1",
                "merchant",
                "merchant-key-1",
                Jose.jwkThumbprint(fixedJwk),
                fixedJwk,
                AT,
                AT.plusSeconds(86_400),
                "peer-merchant-1-id",
                "eyJ.p.b");

        pin("usage_attestation_cbor", usage, UsageAttestation.class);
        pin("peer_key_binding_cbor", binding, PeerKeyBinding.class);
    }

    @Test
    void usageAttestationSignVerifyAndTamperRejection() {
        KeyPair hostEd = Jose.generateEd25519();
        UsageAttestation signed = UsageAttestations.sign(
                "att-live-1",
                UsageAttestation.KIND_RUNTIME_COMPUTE,
                "run:root-99",
                "agent-worker-7",
                "org-host",
                "org-buyer",
                "tokens",
                125_000L,
                AT.minusSeconds(60),
                AT,
                "org-host#ed",
                hostEd.getPrivate(),
                AT);

        Map<String, java.security.PublicKey> trusted = Map.of("org-host#ed", hostEd.getPublic());
        assertThat(UsageAttestations.verify(signed, trusted, "org-host", "org-buyer").valid()).isTrue();
        assertThat(UsageAttestations.verify(signed, trusted, "org-other", "org-buyer").reason()).contains("provider");
        assertThat(UsageAttestations.verify(signed, trusted, "org-host", "org-other").reason()).contains("consumer");
        assertThat(UsageAttestations.verify(signed, Map.of(), "org-host", "org-buyer").reason()).contains("not trusted");

        // Tampering with quantity after signing must fail verification
        UsageAttestation tampered = new UsageAttestation(
                signed.schemaVersion(), signed.id(), signed.kind(), signed.runRoot(), signed.subjectId(),
                signed.providerId(), signed.consumerId(), signed.unit(), 999_999L,
                signed.windowStart(), signed.windowEnd(), signed.issuerKid(), signed.credential(), signed.at());
        assertThat(UsageAttestations.verify(tampered, trusted, "org-host", "org-buyer").reason()).contains("quantity");
    }

    @Test
    void peerKeyBindingAttestsP256CommerceKeyUnderEd25519PeerIdentity() {
        KeyPair peerIdentity = Jose.generateEd25519();
        KeyPair commerceP256 = Jose.generateP256();
        Map<String, Object> commerceJwk = Jose.toJwk((ECPublicKey) commerceP256.getPublic(), "payment-p256-1");

        PeerKeyBinding binding = PeerKeyBinding.issue(
                "bind-live-1",
                "peer-pay-1",
                "payment",
                "payment-p256-1",
                commerceJwk,
                AT,
                AT.plusSeconds(3600),
                "peer-pay-1#ed",
                peerIdentity.getPrivate());

        Map<String, java.security.PublicKey> trustedIds = Map.of("peer-pay-1#ed", peerIdentity.getPublic());
        PeerKeyBinding.Verdict ok = PeerKeyBinding.verify(
                binding, trustedIds, "peer-pay-1", "payment", AT.plusSeconds(30));
        assertThat(ok.valid()).isTrue();
        assertThat(ok.commerceKey()).isEqualTo(commerceP256.getPublic());

        // Wrong role, wrong peer, expired, or swapped JWK must all be rejected
        assertThat(PeerKeyBinding.verify(binding, trustedIds, "peer-pay-1", "merchant", AT.plusSeconds(30)).reason())
                .contains("role");
        assertThat(PeerKeyBinding.verify(binding, trustedIds, "peer-evil", "payment", AT.plusSeconds(30)).reason())
                .contains("peerId");
        assertThat(PeerKeyBinding.verify(binding, trustedIds, "peer-pay-1", "payment", AT.plusSeconds(7200)).reason())
                .contains("expired");

        KeyPair attackerP256 = Jose.generateP256();
        PeerKeyBinding swappedJwk = new PeerKeyBinding(
                binding.schemaVersion(), binding.id(), binding.peerId(), binding.role(), binding.commerceKid(),
                binding.jwkThumbprint(), Jose.toJwk((ECPublicKey) attackerP256.getPublic(), "payment-p256-1"),
                binding.issuedAt(), binding.expiresAt(), binding.identityKid(), binding.attestationJwt());
        assertThat(PeerKeyBinding.verify(swappedJwk, trustedIds, "peer-pay-1", "payment", AT.plusSeconds(30)).reason())
                .contains("thumbprint");
    }

    private static <T> void pin(String name, T value, Class<T> type) throws IOException {
        byte[] bytes = CODEC.toBytes(value);
        assertThat(CODEC.fromBytes(bytes, type)).isEqualTo(value);
        Path vector = Path.of("src/test/resources/vectors/" + name + ".hex");
        String hex = HexFormat.of().formatHex(bytes);
        if (!Files.exists(vector)) {
            Files.createDirectories(vector.getParent());
            Files.writeString(vector, hex + "\n", StandardCharsets.UTF_8);
        }
        assertThat(hex).as(name + " pins the canonical bytes").isEqualTo(Files.readString(vector, StandardCharsets.UTF_8).trim());
    }
}
