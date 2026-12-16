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

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Verifies deployment billing callbacks, runtime compute callbacks, holds, splits, idempotency, and refunds. */
class BillingAccountantTest {

    private static final Instant T0 = Instant.parse("2026-12-15T12:00:00Z");

    private static RateCard standardRates() {
        return new RateCard(RateCard.VERSION, "rc-1", "USD", List.of(
                new RateCard.Rate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_FLAT, "standard", 100L, 1L, 0L),
                new RateCard.Rate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_REPLICA_HOUR, "standard", 3600L, 1L, 1L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_CPU_MILLISECOND, "standard", 1L, 1000L, 1L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_MEMORY_MB_SECOND, "standard", 1L, 1024L, 1L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_GPU_SECOND, "gpu", 50L, 1L, 50L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_TOKEN, "", 20L, 1000L, 1L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_INVOCATION, "", 10L, 1L, 10L),
                new RateCard.Rate(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_BYTE, "", 1L, 1_048_576L, 1L)
        ), T0);
    }

    @Test
    void deploymentLifecycleAccountsStartIntervalsScalingStopAndSplits() {
        InMemoryBillingLedger ledger = new InMemoryBillingLedger();
        List<LedgerEntry> observed = new ArrayList<>();
        ledger.addListener(observed::add);

        // 10% platform fee (1000 bps)
        BillingAccountant accountant = new BillingAccountant(ledger, standardRates(), "org-platform", 1000);

        // Insufficient funds -> pre-deploy gate denies cleanly
        DeploymentContext reqCtx = new DeploymentContext("dep-req-1", "dep-1", "org-buyer", "org-host",
                "wf-1", "standard", 2, "USD", Map.of());
        BillingReceipt denied = accountant.onDeployRequested(reqCtx, 1000L, T0);
        assertThat(denied.accepted()).isFalse();
        assertThat(denied.reason()).contains("insufficient funds");

        // Credit buyer 10,000 cents ($100.00)
        ledger.credit("org-buyer", 10_000L, "USD", "topup-1", "initial deposit", T0);

        // Pre-deploy hold succeeds
        BillingReceipt held = accountant.onDeployRequested(reqCtx, 1000L, T0.plusSeconds(1));
        assertThat(held.accepted()).isTrue();
        assertThat(held.holdId()).isNotBlank();
        assertThat(ledger.balance("org-buyer", "USD").held()).isEqualTo(1000L);
        assertThat(ledger.balance("org-buyer", "USD").available()).isEqualTo(9000L);

        // Deployment started -> flat activation fee (100 cents), split 90 host / 10 platform
        DeploymentContext startCtx = new DeploymentContext("dep-start-1", "dep-1", "org-buyer", "org-host",
                "wf-1", "standard", 2, "USD", Map.of());
        BillingReceipt started = accountant.onDeploymentStarted(startCtx, T0.plusSeconds(2));
        assertThat(started.accepted()).isTrue();
        assertThat(started.chargedAmount()).isEqualTo(100L);

        // Active interval: 2 replicas * 60 seconds = 120 replica-seconds @ 3600 cents/hr (= 1 cent/replica-sec) => 120 cents
        DeploymentContext intCtx = new DeploymentContext("dep-int-1", "dep-1", "org-buyer", "org-host",
                "wf-1", "standard", 2, "USD", Map.of());
        BillingReceipt interval = accountant.onDeploymentInterval(intCtx, Duration.ofSeconds(60), T0.plusSeconds(62));
        assertThat(interval.accepted()).isTrue();
        assertThat(interval.chargedAmount()).isEqualTo(120L);

        // Scale from 2 -> 4 replicas with 30s elapsed at 2 replicas => 60 cents
        DeploymentContext scaleCtx = new DeploymentContext("dep-scale-1", "dep-1", "org-buyer", "org-host",
                "wf-1", "standard", 4, "USD", Map.of());
        BillingReceipt scaled = accountant.onDeploymentScaled(scaleCtx, 2, 4, Duration.ofSeconds(30), T0.plusSeconds(92));
        assertThat(scaled.accepted()).isTrue();
        assertThat(scaled.chargedAmount()).isEqualTo(60L);

        // Stop with final 50s at 4 replicas => 200 cents captured from the 1000 hold, 800 released
        DeploymentContext stopCtx = new DeploymentContext("dep-stop-1", "dep-1", "org-buyer", "org-host",
                "wf-1", "standard", 4, "USD", Map.of());
        BillingReceipt stopped = accountant.onDeploymentStopped(stopCtx, held.holdId(), Duration.ofSeconds(50), T0.plusSeconds(142));
        assertThat(stopped.accepted()).isTrue();
        assertThat(stopped.chargedAmount()).isEqualTo(200L);

        // Total charged = 100 + 120 + 60 + 200 = 480 cents; held = 0; available = 9520
        AccountBalance buyer = ledger.balance("org-buyer", "USD");
        assertThat(buyer.charged()).isEqualTo(480L);
        assertThat(buyer.held()).isZero();
        assertThat(buyer.available()).isEqualTo(9520L);

        // Double-entry conservation: host (90%) = 432, platform (10%) = 48, 432 + 48 = 480
        assertThat(ledger.balance("org-host", "USD").credited()).isEqualTo(432L);
        assertThat(ledger.balance("org-platform", "USD").credited()).isEqualTo(48L);

        // Statement by correlation captures full workflow deployment slice
        BillingStatement stmt = ledger.statementByCorrelation("wf-1", "USD", T0.plusSeconds(200));
        assertThat(stmt.totalCharged()).isEqualTo(480L);
        assertThat(stmt.byCategory().get(BillingEvent.CATEGORY_DEPLOYMENT)).isEqualTo(480L);
        assertThat(observed).isNotEmpty();
    }

    @Test
    void runtimeComputeCallbacksReserveSettleReleaseAndHandleFailures() {
        InMemoryBillingLedger ledger = new InMemoryBillingLedger();
        ledger.credit("org-buyer", 5000L, "USD", "dep-1", "prepaid", T0);
        BillingAccountant accountant = new BillingAccountant(ledger, standardRates(), "org-platform", 500); // 5% fee

        // 1. Reserve-before-invoke for agent call
        ComputeContext startCtx = new ComputeContext("inv-hold-1", "agent-analyst", "org-buyer", "org-seller",
                "wf-99", "standard", "USD", Map.of());
        BillingReceipt hold = accountant.onInvocationStarted(startCtx, 500L, T0);
        assertThat(hold.accepted()).isTrue();
        assertThat(ledger.balance("org-buyer", "USD").held()).isEqualTo(500L);

        // 2. Complete with actual usage: 2500 cpuMs (3c ceil), 2048 memMbSec (2c), 1500 tokens (30c), 1 invocation (10c) => 45c
        ComputeContext doneCtx = new ComputeContext("inv-done-1", "agent-analyst", "org-buyer", "org-seller",
                "wf-99", "standard", "USD", Map.of());
        ComputeUsage usage = new ComputeUsage(2500L, 2048L, 0L, 1500L, 1L, 0L);
        BillingReceipt settled = accountant.onInvocationCompleted(doneCtx, hold.holdId(), usage, T0.plusSeconds(5));
        assertThat(settled.accepted()).isTrue();
        assertThat(settled.chargedAmount()).isEqualTo(45L);
        assertThat(ledger.balance("org-buyer", "USD").held()).isZero();
        assertThat(ledger.balance("org-buyer", "USD").charged()).isEqualTo(45L);
        // 5% of 45 = 2 (integer floor), seller gets 43, platform gets 2
        assertThat(ledger.balance("org-seller", "USD").credited()).isEqualTo(43L);
        assertThat(ledger.balance("org-platform", "USD").credited()).isEqualTo(2L);

        // 3. Non-billable failure releases entire hold cleanly
        ComputeContext failStart = new ComputeContext("inv-hold-2", "agent-analyst", "org-buyer", "org-seller",
                "wf-99", "standard", "USD", Map.of());
        BillingReceipt hold2 = accountant.onInvocationStarted(failStart, 300L, T0.plusSeconds(10));
        assertThat(hold2.accepted()).isTrue();
        BillingReceipt failed = accountant.onInvocationFailed(
                new ComputeContext("inv-fail-2", "agent-analyst", "org-buyer", "org-seller", "wf-99", "standard", "USD", Map.of()),
                hold2.holdId(), false, ComputeUsage.ZERO, T0.plusSeconds(12));
        assertThat(failed.accepted()).isTrue();
        assertThat(failed.chargedAmount()).isZero();
        assertThat(ledger.balance("org-buyer", "USD").held()).isZero();
        assertThat(ledger.balance("org-buyer", "USD").charged()).isEqualTo(45L);

        // 4. Direct GPU compute usage callback (no prior hold): 4 gpuSeconds @ 50c = 200c
        ComputeContext gpuCtx = new ComputeContext("gpu-1", "agent-vision", "org-buyer", "org-seller",
                "wf-99", "gpu", "USD", Map.of());
        BillingReceipt gpu = accountant.onComputeUsage(gpuCtx, new ComputeUsage(0, 0, 4L, 0, 0, 0), T0.plusSeconds(20));
        assertThat(gpu.accepted()).isTrue();
        assertThat(gpu.chargedAmount()).isEqualTo(200L);
        assertThat(ledger.balance("org-buyer", "USD").charged()).isEqualTo(245L);
    }

    @Test
    void idempotencyCreditLimitCurrencyIsolationAndRefundBoundsHold() {
        InMemoryBillingLedger ledger = new InMemoryBillingLedger();
        ledger.setCreditLimit("org-enterprise", "USD", 2000L);
        BillingAccountant accountant = new BillingAccountant(ledger, standardRates());

        // Duplicate event replay never double-charges
        DeploymentContext start = new DeploymentContext("dup-evt-1", "dep-x", "org-enterprise", "",
                "wf-dup", "standard", 1, "USD", Map.of());
        BillingReceipt r1 = accountant.onDeploymentStarted(start, T0);
        BillingReceipt r2 = accountant.onDeploymentStarted(start, T0.plusSeconds(1));
        assertThat(r1.accepted()).isTrue();
        assertThat(r2.accepted()).isTrue();
        assertThat(ledger.balance("org-enterprise", "USD").charged()).isEqualTo(100L);

        // Currency mismatch denied cleanly
        DeploymentContext eur = new DeploymentContext("eur-evt-1", "dep-x", "org-enterprise", "",
                "wf-dup", "standard", 1, "EUR", Map.of());
        assertThat(accountant.onDeploymentStarted(eur, T0).accepted()).isFalse();

        // Partial refund succeeds; over-refund refused
        ledger.refund("dup-evt-1", "ref-1", 60L, "partial credit", T0.plusSeconds(10));
        assertThat(ledger.balance("org-enterprise", "USD").refunded()).isEqualTo(60L);
        assertThat(ledger.balance("org-enterprise", "USD").available()).isEqualTo(1960L);

        assertThatThrownBy(() -> ledger.refund("dup-evt-1", "ref-2", 50L, "too much", T0.plusSeconds(11)))
                .hasMessageContaining("exceeds original charge");

        // Idempotent refund replay returns original entry
        LedgerEntry replayed = ledger.refund("dup-evt-1", "ref-1", 60L, "partial credit", T0.plusSeconds(12));
        assertThat(replayed.amount()).isEqualTo(60L);
        assertThat(ledger.balance("org-enterprise", "USD").refunded()).isEqualTo(60L);
    }
}
