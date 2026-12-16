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

import ai.badmonkey.agentspaces.commerce.Cart;
import ai.badmonkey.agentspaces.common.codec.CborCodec;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Pins canonical CBOR bytes for billing records and verifies record validation invariants. */
class BillingGoldenTest {

    static final CborCodec CODEC = CborCodec.defaultCodec();
    static final Instant AT = Instant.parse("2026-12-15T12:00:00Z");

    static BillingEvent sampleEvent() {
        Map<String, String> meta = new LinkedHashMap<>();
        meta.put("replicas", "2");
        meta.put("tier", "standard");
        return new BillingEvent(BillingEvent.VERSION, "evt-1", BillingEvent.CATEGORY_DEPLOYMENT,
                BillingEvent.ACTION_DEPLOY_ACTIVE, "org-buyer", "org-host", "dep-agent-1", "wf-42",
                BillingEvent.UNIT_REPLICA_SECOND, 3600L, "USD", BillingEvent.RATE_FROM_CARD, meta, AT);
    }

    static RateCard sampleRateCard() {
        return new RateCard(RateCard.VERSION, "rc-default-v1", "USD", List.of(
                new RateCard.Rate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_FLAT, "standard", 100L, 1L, 0L),
                new RateCard.Rate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_REPLICA_HOUR, "standard", 500L, 1L, 10L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_TOKEN, "standard", 15L, 1000L, 1L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_CPU_MILLISECOND, "standard", 2L, 1000L, 1L)),
                AT);
    }

    static LedgerEntry sampleEntry() {
        return new LedgerEntry(LedgerEntry.VERSION, "le-1", "evt-1", LedgerEntry.KIND_CHARGE,
                BillingEvent.CATEGORY_DEPLOYMENT, "org-buyer", "org-host", "dep-agent-1", "wf-42",
                500L, "USD", "deployment:deploy_active (3600 replica_second)", AT);
    }

    static BillingStatement sampleStatement() {
        Map<String, Long> byCategory = new LinkedHashMap<>();
        byCategory.put(BillingEvent.CATEGORY_DEPLOYMENT, 500L);
        return new BillingStatement(BillingStatement.VERSION, "wf-42", "USD", 1000L, 500L, 0L, 0L, 0L,
                byCategory, List.of(sampleEntry()), AT, AT.plusSeconds(3600), AT.plusSeconds(3600));
    }

    @Test
    void billingRecordsRoundTripAndPinGoldenVectors() throws IOException {
        pin("billing_event_cbor", sampleEvent(), BillingEvent.class);
        pin("rate_card_cbor", sampleRateCard(), RateCard.class);
        pin("ledger_entry_cbor", sampleEntry(), LedgerEntry.class);
        pin("billing_statement_cbor", sampleStatement(), BillingStatement.class);
    }

    @Test
    void billingRecordsAndCartRefuseInvalidValues() {
        assertThatThrownBy(() -> new BillingEvent(1, "", BillingEvent.CATEGORY_DEPLOYMENT,
                BillingEvent.ACTION_DEPLOY_START, "acct", "", "sub", "", BillingEvent.UNIT_FLAT, 1, "USD", -1, Map.of(), AT))
                .hasMessageContaining("id");
        assertThatThrownBy(() -> new BillingEvent(1, "e", "unknown",
                BillingEvent.ACTION_DEPLOY_START, "acct", "", "sub", "", BillingEvent.UNIT_FLAT, 1, "USD", -1, Map.of(), AT))
                .hasMessageContaining("category");
        assertThatThrownBy(() -> new BillingEvent(1, "e", BillingEvent.CATEGORY_DEPLOYMENT,
                BillingEvent.ACTION_DEPLOY_START, "acct", "", "sub", "", BillingEvent.UNIT_FLAT, 1, "usd", -1, Map.of(), AT))
                .hasMessageContaining("ISO 4217");
        assertThatThrownBy(() -> new RateCard.Rate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_FLAT, "", 10, 0, 0))
                .hasMessageContaining("perUnits");
        assertThatThrownBy(() -> new LedgerEntry(1, "le-1", "e-1", "bogus", BillingEvent.CATEGORY_TASK,
                "a", "", "s", "", 10, "USD", "", AT))
                .hasMessageContaining("entryKind");
        assertThatThrownBy(() -> new ComputeUsage(-1, 0, 0, 0, 0, 0))
                .hasMessageContaining("negative");

        // Cart overflow protection
        Cart.Item huge = new Cart.Item("sku-1", "Huge", Long.MAX_VALUE, 2L);
        assertThatThrownBy(huge::subtotal).isInstanceOf(ArithmeticException.class);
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
