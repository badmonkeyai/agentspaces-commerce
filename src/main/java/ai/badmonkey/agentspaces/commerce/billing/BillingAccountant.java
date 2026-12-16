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

import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reference implementation of {@link DeploymentBillingCallback} and {@link RuntimeComputeBillingCallback}
 * backed by a {@link BillingLedger} and a {@link RateCard}.
 *
 * <p>This class performs pure quoting, hold gating, rating, and ledger accounting. It starts no background threads
 * and performs no monitoring.
 */
public final class BillingAccountant implements DeploymentBillingCallback, RuntimeComputeBillingCallback {

    private final BillingLedger ledger;
    private final RateCard rateCard;
    private final String platformAccountId;
    private final int platformFeeBps;

    public BillingAccountant(BillingLedger ledger, RateCard rateCard) {
        this(ledger, rateCard, "", 0);
    }

    public BillingAccountant(BillingLedger ledger, RateCard rateCard, String platformAccountId, int platformFeeBps) {
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.rateCard = Objects.requireNonNull(rateCard, "rateCard");
        this.platformAccountId = platformAccountId == null || platformAccountId.isBlank() ? "" : platformAccountId;
        if (platformFeeBps < 0 || platformFeeBps > 10_000) {
            throw new IllegalArgumentException("platformFeeBps must be between 0 and 10000: " + platformFeeBps);
        }
        this.platformFeeBps = platformFeeBps;
    }

    public BillingLedger ledger() {
        return ledger;
    }

    public RateCard rateCard() {
        return rateCard;
    }

    public String platformAccountId() {
        return platformAccountId;
    }

    public int platformFeeBps() {
        return platformFeeBps;
    }

    // --- DeploymentBillingCallback ---

    @Override
    public BillingReceipt onDeployRequested(DeploymentContext ctx, long reserveAmount, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (reserveAmount < 0) {
            throw new IllegalArgumentException("reserveAmount must not be negative: " + reserveAmount);
        }
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        if (reserveAmount == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        try {
            LedgerEntry hold = ledger.hold(ctx.accountId(), reserveAmount, ctx.currency(), BillingEvent.CATEGORY_DEPLOYMENT,
                    ctx.correlationId(), ctx.deploymentId(), ctx.eventId(),
                    "pre-deploy reserve for " + ctx.deploymentId(), at);
            return BillingReceipt.allowed(hold.id(), 0L, ctx.currency(), List.of(hold));
        } catch (InsufficientFundsException e) {
            return BillingReceipt.denied(ctx.currency(), e.getMessage());
        }
    }

    @Override
    public BillingReceipt onDeploymentStarted(DeploymentContext ctx, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        long fee = rateCard.findRate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_FLAT, ctx.tier())
                .map(r -> r.compute(1))
                .orElse(0L);
        if (fee == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        BillingEvent event = deploymentEvent(ctx, BillingEvent.ACTION_DEPLOY_START, BillingEvent.UNIT_FLAT, 1L, at);
        return chargeEvent(event, fee);
    }

    @Override
    public BillingReceipt onDeploymentScaled(DeploymentContext ctx, int previousReplicas, int newReplicas,
                                             Duration elapsedBeforeScale, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (previousReplicas < 0 || newReplicas < 0) {
            throw new IllegalArgumentException("replicas must not be negative");
        }
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        if (elapsedBeforeScale != null && elapsedBeforeScale.isNegative()) {
            throw new IllegalArgumentException("elapsedBeforeScale must not be negative: " + elapsedBeforeScale);
        }
        if (elapsedBeforeScale == null || elapsedBeforeScale.isZero() || previousReplicas == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        DeploymentContext priorSlice = new DeploymentContext(ctx.eventId(), ctx.deploymentId(), ctx.accountId(),
                ctx.providerId(), ctx.correlationId(), ctx.tier(), previousReplicas, ctx.currency(), ctx.metadata());
        return billDeploymentDuration(priorSlice, BillingEvent.ACTION_DEPLOY_SCALE, elapsedBeforeScale, at);
    }

    @Override
    public BillingReceipt onDeploymentInterval(DeploymentContext ctx, Duration activeDuration, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(activeDuration, "activeDuration");
        Objects.requireNonNull(at, "at");
        return billDeploymentDuration(ctx, BillingEvent.ACTION_DEPLOY_ACTIVE, activeDuration, at);
    }

    @Override
    public BillingReceipt onDeploymentStopped(DeploymentContext ctx, String holdId, Duration finalDuration, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        long finalCharge = quoteDeploymentDuration(ctx, finalDuration);
        if (holdId != null && !holdId.isBlank()) {
            try {
                List<LedgerEntry> entries = ledger.captureHold(holdId, ctx.eventId(), finalCharge,
                        BillingEvent.CATEGORY_DEPLOYMENT, ctx.providerId(), platformAccountId, platformFeeBps,
                        "deployment stop " + ctx.deploymentId(), at);
                return BillingReceipt.allowed(holdId, committedChargeAmount(entries), ctx.currency(), entries);
            } catch (InsufficientFundsException e) {
                return BillingReceipt.denied(ctx.currency(), e.getMessage());
            }
        }
        if (finalCharge == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        long replicaSeconds = replicaSeconds(ctx.replicas(), finalDuration);
        BillingEvent event = deploymentEvent(ctx, BillingEvent.ACTION_DEPLOY_STOP,
                BillingEvent.UNIT_REPLICA_SECOND, replicaSeconds, at);
        return chargeEvent(event, finalCharge);
    }

    // --- RuntimeComputeBillingCallback ---

    @Override
    public BillingReceipt onComputeUsage(ComputeContext ctx, ComputeUsage usage, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(usage, "usage");
        Objects.requireNonNull(at, "at");
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        if (usage.isZero()) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        long total = quoteComputeUsage(ctx.tier(), usage);
        if (total == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        // Record all compute dimensions atomically in a single charge event so partial failures never corrupt the ledger
        Map<String, String> meta = new LinkedHashMap<>(ctx.metadata());
        meta.put("tier", ctx.tier());
        meta.put("cpuMillis", Long.toString(usage.cpuMillis()));
        meta.put("memoryMbSeconds", Long.toString(usage.memoryMbSeconds()));
        meta.put("gpuSeconds", Long.toString(usage.gpuSeconds()));
        meta.put("tokens", Long.toString(usage.tokens()));
        meta.put("invocations", Long.toString(usage.invocations()));
        meta.put("bytes", Long.toString(usage.bytes()));
        BillingEvent event = new BillingEvent(BillingEvent.VERSION, ctx.eventId(),
                BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.ACTION_COMPUTE_USAGE, ctx.accountId(),
                ctx.providerId(), ctx.agentId(), ctx.correlationId(), BillingEvent.UNIT_FLAT, 1L, ctx.currency(),
                BillingEvent.RATE_FROM_CARD, meta, at);
        return chargeEvent(event, total);
    }

    @Override
    public BillingReceipt onInvocationStarted(ComputeContext ctx, long estimatedMaxAmount, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (estimatedMaxAmount < 0) {
            throw new IllegalArgumentException("estimatedMaxAmount must not be negative: " + estimatedMaxAmount);
        }
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        if (estimatedMaxAmount == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        try {
            LedgerEntry hold = ledger.hold(ctx.accountId(), estimatedMaxAmount, ctx.currency(),
                    BillingEvent.CATEGORY_RUNTIME_COMPUTE, ctx.correlationId(), ctx.agentId(),
                    ctx.eventId(), "invocation hold for " + ctx.agentId(), at);
            return BillingReceipt.allowed(hold.id(), 0L, ctx.currency(), List.of(hold));
        } catch (InsufficientFundsException e) {
            return BillingReceipt.denied(ctx.currency(), e.getMessage());
        }
    }

    @Override
    public BillingReceipt onInvocationCompleted(ComputeContext ctx, String holdId, ComputeUsage actualUsage, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(actualUsage, "actualUsage");
        Objects.requireNonNull(at, "at");
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        long amount = quoteComputeUsage(ctx.tier(), actualUsage);
        if (holdId != null && !holdId.isBlank()) {
            try {
                List<LedgerEntry> entries = ledger.captureHold(holdId, ctx.eventId(), amount,
                        BillingEvent.CATEGORY_RUNTIME_COMPUTE, ctx.providerId(), platformAccountId, platformFeeBps,
                        "invocation settlement for " + ctx.agentId(), at);
                return BillingReceipt.allowed(holdId, committedChargeAmount(entries), ctx.currency(), entries);
            } catch (InsufficientFundsException e) {
                return BillingReceipt.denied(ctx.currency(), e.getMessage());
            }
        }
        return onComputeUsage(ctx, actualUsage, at);
    }

    @Override
    public BillingReceipt onInvocationFailed(ComputeContext ctx, String holdId, boolean billable,
                                             ComputeUsage actualUsage, Instant at) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(at, "at");
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        if (!billable) {
            if (holdId != null && !holdId.isBlank()) {
                LedgerEntry release = ledger.releaseHold(holdId, "invocation failed (non-billable): " + ctx.agentId(), at);
                return BillingReceipt.allowed(holdId, 0L, ctx.currency(), List.of(release));
            }
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        ComputeUsage usage = actualUsage == null ? ComputeUsage.ZERO : actualUsage;
        return onInvocationCompleted(ctx, holdId, usage, at);
    }

    /** Quotes the total minor-unit cost of {@code usage} under {@code tier} across all configured compute dimensions. */
    public long quoteComputeUsage(String tier, ComputeUsage usage) {
        Objects.requireNonNull(usage, "usage");
        long total = 0L;
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_CPU_MILLISECOND, tier, usage.cpuMillis()));
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_MEMORY_MB_SECOND, tier, usage.memoryMbSeconds()));
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_GPU_SECOND, tier, usage.gpuSeconds()));
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_TOKEN, tier, usage.tokens()));
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_INVOCATION, tier, usage.invocations()));
        total = Math.addExact(total, quoteDimension(BillingEvent.CATEGORY_RUNTIME_COMPUTE, BillingEvent.UNIT_BYTE, tier, usage.bytes()));
        return total;
    }

    /** Quotes a deployment active duration for {@code ctx.replicas()} using {@code replica_second} or {@code replica_hour}. */
    public long quoteDeploymentDuration(DeploymentContext ctx, Duration activeDuration) {
        if (activeDuration == null) {
            return 0L;
        }
        if (activeDuration.isNegative()) {
            throw new IllegalArgumentException("activeDuration must not be negative: " + activeDuration);
        }
        if (activeDuration.isZero() || ctx.replicas() == 0) {
            return 0L;
        }
        long repSec = replicaSeconds(ctx.replicas(), activeDuration);
        if (repSec == 0) {
            return 0L;
        }
        var perSecond = rateCard.findRate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_REPLICA_SECOND, ctx.tier());
        if (perSecond.isPresent()) {
            return perSecond.get().compute(repSec);
        }
        var perHour = rateCard.findRate(BillingEvent.CATEGORY_DEPLOYMENT, BillingEvent.UNIT_REPLICA_HOUR, ctx.tier());
        if (perHour.isPresent()) {
            RateCard.Rate r = perHour.get();
            BigInteger numerator = BigInteger.valueOf(repSec).multiply(BigInteger.valueOf(r.unitPrice()));
            BigInteger divisor = BigInteger.valueOf(r.perUnits()).multiply(BigInteger.valueOf(3_600L));
            BigInteger[] qr = numerator.divideAndRemainder(divisor);
            BigInteger rounded = qr[1].signum() > 0 ? qr[0].add(BigInteger.ONE) : qr[0];
            return Math.max(r.minimumCharge(), rounded.longValueExact());
        }
        return 0L;
    }

    private BillingReceipt billDeploymentDuration(DeploymentContext ctx, String action, Duration duration, Instant at) {
        if (!rateCard.currency().equals(ctx.currency())) {
            return BillingReceipt.denied(ctx.currency(), "currency mismatch with rate card " + rateCard.currency());
        }
        long amount = quoteDeploymentDuration(ctx, duration);
        if (amount == 0) {
            return BillingReceipt.allowed("", 0L, ctx.currency(), List.of());
        }
        long repSec = replicaSeconds(ctx.replicas(), duration);
        BillingEvent event = deploymentEvent(ctx, action, BillingEvent.UNIT_REPLICA_SECOND, repSec, at);
        return chargeEvent(event, amount);
    }

    private BillingReceipt chargeEvent(BillingEvent event, long amount) {
        try {
            List<LedgerEntry> entries = ledger.recordCharge(event, amount, platformAccountId, platformFeeBps);
            return BillingReceipt.allowed("", committedChargeAmount(entries), event.currency(), entries);
        } catch (InsufficientFundsException e) {
            return BillingReceipt.denied(event.currency(), e.getMessage());
        }
    }

    private static long committedChargeAmount(List<LedgerEntry> entries) {
        long sum = 0L;
        for (LedgerEntry entry : entries) {
            if (LedgerEntry.KIND_CHARGE.equals(entry.entryKind())) {
                sum = Math.addExact(sum, entry.amount());
            }
        }
        return sum;
    }

    private long quoteDimension(String category, String unit, String tier, long quantity) {
        if (quantity <= 0) {
            return 0L;
        }
        return rateCard.findRate(category, unit, tier)
                .map(r -> r.compute(quantity))
                .orElse(0L);
    }

    private static BillingEvent deploymentEvent(DeploymentContext ctx, String action, String unit, long quantity, Instant at) {
        Map<String, String> meta = new LinkedHashMap<>(ctx.metadata());
        meta.put("tier", ctx.tier());
        meta.put("replicas", Integer.toString(ctx.replicas()));
        return new BillingEvent(BillingEvent.VERSION, ctx.eventId(), BillingEvent.CATEGORY_DEPLOYMENT, action,
                ctx.accountId(), ctx.providerId(), ctx.deploymentId(), ctx.correlationId(), unit, quantity,
                ctx.currency(), BillingEvent.RATE_FROM_CARD, meta, at);
    }

    private static long replicaSeconds(int replicas, Duration duration) {
        if (duration == null || duration.isZero() || replicas == 0) {
            return 0L;
        }
        long secs = duration.getSeconds();
        if (duration.getNano() > 0) {
            secs = Math.addExact(secs, 1L);
        }
        return Math.multiplyExact((long) replicas, secs);
    }
}
