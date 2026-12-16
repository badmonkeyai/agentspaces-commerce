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
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Pins canonical CBOR vectors for Receipt & Entitlement and tests Entitlements.issue/verify. */
class ReceiptAndEntitlementTest {

    private static final CborCodec CODEC = CborCodec.defaultCodec();
    private static final Instant AT = Instant.parse("2026-12-15T12:00:00Z");

    @Test
    void receiptAndEntitlementPinGoldenVectors() throws IOException {
        Map<String, Long> splits = new LinkedHashMap<>();
        splits.put("org-seller", 4500L);
        splits.put("org-platform", 500L);
        Receipt receipt = new Receipt(Receipt.VERSION, "rcpt-1", "ord-1", "mnd-1", "ledger",
                "settle-ref-1", 5000L, "USD", Receipt.SETTLED, splits, AT);
        Entitlement entitlement = new Entitlement(Entitlement.VERSION, "ent-1", "sha256:abc123",
                "org-buyer", "org-seller", Entitlement.LICENSE_RENTAL, 4, AT, AT.plusSeconds(86_400),
                "market-1", Map.of(Entitlement.JWT_KEY, "eyJ.a.b"), AT);

        pin("receipt_cbor", receipt, Receipt.class);
        pin("entitlement_cbor", entitlement, Entitlement.class);
    }

    @Test
    void entitlementIssueAndVerifyEnforceSignatureBuyerDigestWindowAndReplicas() {
        KeyPair issuerEd = Jose.generateEd25519();
        Entitlement ent = Entitlements.issue("ent-live-1", "sha256:bundle-xyz", "org-buyer", "org-seller",
                Entitlement.LICENSE_SEAT, 3, AT, AT.plusSeconds(3600), "market-ed-1", issuerEd.getPrivate(), AT);

        Map<String, java.security.PublicKey> trusted = Map.of("market-ed-1", issuerEd.getPublic());
        assertThat(Entitlements.verify(ent, trusted, "org-buyer", "sha256:bundle-xyz", 2, AT.plusSeconds(60)).valid())
                .isTrue();
        assertThat(Entitlements.verify(ent, trusted, "org-other", "sha256:bundle-xyz", 1, AT.plusSeconds(60)).reason())
                .contains("buyer");
        assertThat(Entitlements.verify(ent, trusted, "org-buyer", "sha256:wrong", 1, AT.plusSeconds(60)).reason())
                .contains("digest");
        assertThat(Entitlements.verify(ent, trusted, "org-buyer", "sha256:bundle-xyz", 4, AT.plusSeconds(60)).reason())
                .contains("maxReplicas");
        assertThat(Entitlements.verify(ent, trusted, "org-buyer", "sha256:bundle-xyz", 1, AT.plusSeconds(7200)).reason())
                .contains("expired");
        assertThat(Entitlements.verify(ent, Map.of(), "org-buyer", "sha256:bundle-xyz", 1, AT.plusSeconds(60)).reason())
                .contains("not trusted");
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
