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
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe, in-memory reference {@link BillingLedger} enforcing strict currency isolation, overflow-safe
 * arithmetic, idempotent event keys, atomic hold/capture/release, provider/platform fee splits, and over-refund
 * refusal.
 */
public final class InMemoryBillingLedger implements BillingLedger {

    private static final int MAX_FEE_BPS = 10_000;

    private record AccountKey(String accountId, String currency) {}

    private static final class AccountState {
        long credited;
        long charged;
        long held;
        long refunded;
        long creditLimit;

        long available() {
            BigInteger avail = BigInteger.valueOf(credited)
                    .add(BigInteger.valueOf(refunded))
                    .subtract(BigInteger.valueOf(charged))
                    .subtract(BigInteger.valueOf(held))
                    .add(BigInteger.valueOf(creditLimit));
            if (avail.compareTo(BigInteger.valueOf(Long.MAX_VALUE)) > 0) {
                return Long.MAX_VALUE;
            }
            if (avail.compareTo(BigInteger.valueOf(Long.MIN_VALUE)) < 0) {
                return Long.MIN_VALUE;
            }
            return avail.longValueExact();
        }

        AccountBalance snapshot(AccountKey key) {
            return new AccountBalance(key.accountId(), key.currency(), credited, charged, held, refunded, creditLimit, available());
        }
    }

    private static final class HoldRecord {
        final String holdId;
        final String accountId;
        final String currency;
        final String category;
        final String correlationId;
        final String subjectId;
        final long amount;
        final LedgerEntry entry;
        boolean closed;
        LedgerEntry releaseEntry;

        HoldRecord(String holdId, String accountId, String currency, String category, String correlationId,
                   String subjectId, long amount, LedgerEntry entry) {
            this.holdId = holdId;
            this.accountId = accountId;
            this.currency = currency;
            this.category = category;
            this.correlationId = correlationId;
            this.subjectId = subjectId;
            this.amount = amount;
            this.entry = entry;
        }
    }

    private static final class ChargeRecord {
        final String eventId;
        final String accountId;
        final String currency;
        final String category;
        final String correlationId;
        final String subjectId;
        final long amount;
        final String providerId;
        final long providerShare;
        final String platformId;
        final long platformShare;
        long refunded;
        long providerRefunded;
        long platformRefunded;

        ChargeRecord(String eventId, String accountId, String currency, String category, String correlationId,
                     String subjectId, long amount, String providerId, long providerShare,
                     String platformId, long platformShare) {
            this.eventId = eventId;
            this.accountId = accountId;
            this.currency = currency;
            this.category = category;
            this.correlationId = correlationId;
            this.subjectId = subjectId;
            this.amount = amount;
            this.providerId = providerId == null || providerId.isBlank() ? "" : providerId;
            this.providerShare = providerShare;
            this.platformId = platformId == null || platformId.isBlank() ? "" : platformId;
            this.platformShare = platformShare;
        }
    }

    private record ChargeIdempotency(String holdId, String accountId, String currency, long amount, List<LedgerEntry> entries) {}

    private record RefundIdempotency(String originalEventId, long amount, LedgerEntry entry) {}

    private final AtomicLong seq = new AtomicLong(0);
    private final Map<AccountKey, AccountState> accounts = new HashMap<>();
    private final List<LedgerEntry> journal = new ArrayList<>();
    private final Map<String, LedgerEntry> creditsByRef = new HashMap<>();
    private final Map<String, HoldRecord> holdsById = new HashMap<>();
    private final Map<String, HoldRecord> holdsByRef = new HashMap<>();
    private final Map<String, ChargeIdempotency> chargesByEvent = new HashMap<>();
    private final Map<String, ChargeRecord> chargeRecords = new HashMap<>();
    private final Map<String, RefundIdempotency> refundsByRef = new HashMap<>();
    private final List<BillingListener> listeners = new CopyOnWriteArrayList<>();

    @Override
    public LedgerEntry credit(String accountId, long amount, String currency, String refId, String description, Instant at) {
        validatePositiveOrZero(amount, "amount");
        BillingEvent.validateCurrency(currency);
        requireNonBlank(accountId, "accountId");
        requireNonBlank(refId, "refId");
        Objects.requireNonNull(at, "at");

        LedgerEntry committed;
        synchronized (this) {
            LedgerEntry existing = creditsByRef.get(refId);
            if (existing != null) {
                if (!existing.accountId().equals(accountId) || !existing.currency().equals(currency) || existing.amount() != amount) {
                    throw new IllegalStateException("idempotency key conflict for credit refId " + refId);
                }
                return existing;
            }
            AccountState state = stateOf(accountId, currency);
            long nextCredited = Math.addExact(state.credited, amount);
            committed = append(refId, LedgerEntry.KIND_CREDIT, LedgerEntry.CATEGORY_SETTLEMENT,
                    accountId, "", "", "", amount, currency, description, at);
            state.credited = nextCredited;
            creditsByRef.put(refId, committed);
        }
        notifyListeners(List.of(committed));
        return committed;
    }

    @Override
    public synchronized void setCreditLimit(String accountId, String currency, long creditLimit) {
        requireNonBlank(accountId, "accountId");
        BillingEvent.validateCurrency(currency);
        validatePositiveOrZero(creditLimit, "creditLimit");
        stateOf(accountId, currency).creditLimit = creditLimit;
    }

    @Override
    public LedgerEntry hold(String accountId, long amount, String currency, String category, String correlationId,
                            String subjectId, String refId, String description, Instant at) {
        requireNonBlank(accountId, "accountId");
        validatePositiveOrZero(amount, "amount");
        BillingEvent.validateCurrency(currency);
        validateCategory(category);
        requireNonBlank(refId, "refId");
        Objects.requireNonNull(at, "at");

        LedgerEntry committed;
        synchronized (this) {
            HoldRecord existing = holdsByRef.get(refId);
            if (existing != null) {
                if (!existing.accountId.equals(accountId) || !existing.currency.equals(currency) || existing.amount != amount) {
                    throw new IllegalStateException("idempotency key conflict for hold refId " + refId);
                }
                return existing.entry;
            }
            AccountState state = stateOf(accountId, currency);
            long available = state.available();
            if (available < amount) {
                throw new InsufficientFundsException(accountId, currency, amount, available);
            }
            long nextHeld = Math.addExact(state.held, amount);
            committed = append(refId, LedgerEntry.KIND_HOLD, category, accountId, "",
                    subjectId, correlationId, amount, currency, description, at);
            state.held = nextHeld;
            HoldRecord hold = new HoldRecord(committed.id(), accountId, currency, category,
                    correlationId == null ? "" : correlationId, subjectId == null ? "" : subjectId, amount, committed);
            holdsById.put(hold.holdId, hold);
            holdsByRef.put(refId, hold);
        }
        notifyListeners(List.of(committed));
        return committed;
    }

    @Override
    public List<LedgerEntry> captureHold(String holdId, String eventId, long actualAmount, String category,
                                         String providerId, String platformAccountId, int platformFeeBps,
                                         String description, Instant at) {
        requireNonBlank(holdId, "holdId");
        requireNonBlank(eventId, "eventId");
        validatePositiveOrZero(actualAmount, "actualAmount");
        validateCategory(category);
        validateFeeBps(platformFeeBps);
        Objects.requireNonNull(at, "at");

        List<LedgerEntry> committed;
        synchronized (this) {
            ChargeIdempotency existing = chargesByEvent.get(eventId);
            if (existing != null) {
                if (!holdId.equals(existing.holdId) || existing.amount != actualAmount) {
                    throw new IllegalStateException("idempotency key conflict for captureHold eventId " + eventId);
                }
                return existing.entries;
            }
            HoldRecord hold = holdsById.get(holdId);
            if (hold == null) {
                throw new IllegalArgumentException("unknown holdId: " + holdId);
            }
            if (hold.closed) {
                throw new IllegalStateException("hold already closed: " + holdId);
            }
            AccountState payer = stateOf(hold.accountId, hold.currency);
            long additionalNeeded = actualAmount > hold.amount ? Math.subtractExact(actualAmount, hold.amount) : 0L;
            long available = payer.available();
            if (available < additionalNeeded) {
                throw new InsufficientFundsException(hold.accountId, hold.currency, actualAmount,
                        BigInteger.valueOf(available).add(BigInteger.valueOf(hold.amount)).min(BigInteger.valueOf(Long.MAX_VALUE)).longValueExact());
            }
            long nextHeld = Math.subtractExact(payer.held, hold.amount);
            long nextCharged = actualAmount > 0 ? Math.addExact(payer.charged, actualAmount) : payer.charged;
            long unspent = hold.amount > actualAmount ? Math.subtractExact(hold.amount, actualAmount) : 0L;

            String targetProvider = normalizeOptionalAccount(providerId);
            SplitAmounts splits = actualAmount > 0
                    ? computeSplits(targetProvider, platformAccountId, platformFeeBps, actualAmount)
                    : new SplitAmounts("", 0L, "", 0L);

            // Precompute all target balances and build entries BEFORE any state mutation (atomic on overflow)
            Map<AccountKey, Long> creditDeltas = new LinkedHashMap<>();
            if (splits.providerShare > 0 && !splits.provider.isEmpty()) {
                creditDeltas.merge(new AccountKey(splits.provider, hold.currency), splits.providerShare, Math::addExact);
            }
            if (splits.platformFee > 0 && !splits.platform.isEmpty()) {
                creditDeltas.merge(new AccountKey(splits.platform, hold.currency), splits.platformFee, Math::addExact);
            }
            Map<AccountKey, Long> nextCreditedMap = new LinkedHashMap<>();
            for (var e : creditDeltas.entrySet()) {
                AccountState target = accounts.get(e.getKey());
                long cur = target == null ? 0L : target.credited;
                nextCreditedMap.put(e.getKey(), Math.addExact(cur, e.getValue()));
            }

            List<LedgerEntry> staged = new ArrayList<>();
            ChargeRecord chargeRecord = null;
            if (actualAmount > 0) {
                staged.add(buildEntry(eventId, LedgerEntry.KIND_CHARGE, category, hold.accountId, targetProvider,
                        hold.subjectId, hold.correlationId, actualAmount, hold.currency, description, at));
                chargeRecord = new ChargeRecord(eventId, hold.accountId, hold.currency, category,
                        hold.correlationId, hold.subjectId, actualAmount,
                        splits.provider, splits.providerShare, splits.platform, splits.platformFee);
                stageSplits(eventId, category, hold.accountId, splits,
                        hold.subjectId, hold.correlationId, hold.currency, description, at, staged);
            }
            if (unspent > 0) {
                staged.add(buildEntry(eventId + ":release", LedgerEntry.KIND_RELEASE, category, hold.accountId, "",
                        hold.subjectId, hold.correlationId, unspent, hold.currency,
                        "release unspent hold " + holdId, at));
            }

            // Commit phase: cannot overflow or throw
            payer.held = nextHeld;
            payer.charged = nextCharged;
            for (var e : nextCreditedMap.entrySet()) {
                stateOf(e.getKey().accountId(), e.getKey().currency()).credited = e.getValue();
            }
            hold.closed = true;
            if (chargeRecord != null) {
                chargeRecords.put(eventId, chargeRecord);
            }
            journal.addAll(staged);
            committed = List.copyOf(staged);
            chargesByEvent.put(eventId, new ChargeIdempotency(holdId, hold.accountId, hold.currency, actualAmount, committed));
        }
        notifyListeners(committed);
        return committed;
    }

    @Override
    public LedgerEntry releaseHold(String holdId, String reason, Instant at) {
        requireNonBlank(holdId, "holdId");
        Objects.requireNonNull(at, "at");

        LedgerEntry committed;
        synchronized (this) {
            HoldRecord hold = holdsById.get(holdId);
            if (hold == null) {
                throw new IllegalArgumentException("unknown holdId: " + holdId);
            }
            if (hold.closed) {
                if (hold.releaseEntry != null) {
                    return hold.releaseEntry;
                }
                throw new IllegalStateException("hold already captured: " + holdId);
            }
            AccountState payer = stateOf(hold.accountId, hold.currency);
            payer.held = Math.subtractExact(payer.held, hold.amount);
            hold.closed = true;
            committed = append(holdId + ":release", LedgerEntry.KIND_RELEASE, hold.category, hold.accountId, "",
                    hold.subjectId, hold.correlationId, hold.amount, hold.currency,
                    reason == null || reason.isBlank() ? "release hold " + holdId : reason, at);
            hold.releaseEntry = committed;
        }
        notifyListeners(List.of(committed));
        return committed;
    }

    @Override
    public List<LedgerEntry> recordCharge(BillingEvent event, long amount, String platformAccountId, int platformFeeBps) {
        Objects.requireNonNull(event, "event");
        validatePositiveOrZero(amount, "amount");
        validateFeeBps(platformFeeBps);

        List<LedgerEntry> committed;
        synchronized (this) {
            ChargeIdempotency existing = chargesByEvent.get(event.id());
            if (existing != null) {
                if (!existing.holdId.isEmpty()
                        || !existing.accountId.equals(event.accountId())
                        || !existing.currency.equals(event.currency())
                        || existing.amount != amount) {
                    throw new IllegalStateException("idempotency key conflict for charge eventId " + event.id());
                }
                return existing.entries;
            }
            AccountState payer = stateOf(event.accountId(), event.currency());
            long available = payer.available();
            if (available < amount) {
                throw new InsufficientFundsException(event.accountId(), event.currency(), amount, available);
            }
            List<LedgerEntry> staged = new ArrayList<>();
            long nextCharged = amount > 0 ? Math.addExact(payer.charged, amount) : payer.charged;
            Map<AccountKey, Long> nextCreditedMap = new LinkedHashMap<>();
            ChargeRecord chargeRecord = null;
            if (amount > 0) {
                SplitAmounts splits = computeSplits(event.providerId(), platformAccountId, platformFeeBps, amount);
                Map<AccountKey, Long> creditDeltas = new LinkedHashMap<>();
                if (splits.providerShare > 0 && !splits.provider.isEmpty()) {
                    creditDeltas.merge(new AccountKey(splits.provider, event.currency()), splits.providerShare, Math::addExact);
                }
                if (splits.platformFee > 0 && !splits.platform.isEmpty()) {
                    creditDeltas.merge(new AccountKey(splits.platform, event.currency()), splits.platformFee, Math::addExact);
                }
                for (var e : creditDeltas.entrySet()) {
                    AccountState target = accounts.get(e.getKey());
                    long cur = target == null ? 0L : target.credited;
                    nextCreditedMap.put(e.getKey(), Math.addExact(cur, e.getValue()));
                }
                String description = event.category() + ":" + event.action() + " (" + event.quantity() + " " + event.unit() + ")";
                staged.add(buildEntry(event.id(), LedgerEntry.KIND_CHARGE, event.category(), event.accountId(),
                        splits.provider, event.subjectId(), event.correlationId(), amount, event.currency(),
                        description, event.at()));
                chargeRecord = new ChargeRecord(event.id(), event.accountId(), event.currency(),
                        event.category(), event.correlationId(), event.subjectId(), amount,
                        splits.provider, splits.providerShare, splits.platform, splits.platformFee);
                stageSplits(event.id(), event.category(), event.accountId(), splits,
                        event.subjectId(), event.correlationId(), event.currency(),
                        description, event.at(), staged);
            }
            // Commit phase
            payer.charged = nextCharged;
            for (var e : nextCreditedMap.entrySet()) {
                stateOf(e.getKey().accountId(), e.getKey().currency()).credited = e.getValue();
            }
            if (chargeRecord != null) {
                chargeRecords.put(event.id(), chargeRecord);
            }
            journal.addAll(staged);
            committed = List.copyOf(staged);
            chargesByEvent.put(event.id(), new ChargeIdempotency("", event.accountId(), event.currency(), amount, committed));
        }
        notifyListeners(committed);
        return committed;
    }

    @Override
    public LedgerEntry refund(String originalEventId, String refundEventId, long amount, String reason, Instant at) {
        requireNonBlank(originalEventId, "originalEventId");
        requireNonBlank(refundEventId, "refundEventId");
        if (amount <= 0) {
            throw new IllegalArgumentException("refund amount must be positive: " + amount);
        }
        Objects.requireNonNull(at, "at");

        List<LedgerEntry> committedEntries;
        LedgerEntry committed;
        synchronized (this) {
            RefundIdempotency existing = refundsByRef.get(refundEventId);
            if (existing != null) {
                if (!existing.originalEventId.equals(originalEventId) || existing.amount != amount) {
                    throw new IllegalStateException("idempotency key conflict for refundEventId " + refundEventId);
                }
                return existing.entry;
            }
            ChargeRecord charge = chargeRecords.get(originalEventId);
            if (charge == null) {
                throw new IllegalArgumentException("unknown charged eventId: " + originalEventId);
            }
            long totalAfter = Math.addExact(charge.refunded, amount);
            if (totalAfter > charge.amount) {
                throw new IllegalArgumentException("refund " + totalAfter + " exceeds original charge " + charge.amount);
            }

            // Conservation of value: proportionally claw back provider & platform split payouts
            long providerClawback = 0L;
            long platformClawback = 0L;
            long totalSplit = Math.addExact(charge.providerShare, charge.platformShare);
            if (totalSplit > 0) {
                long targetProviderTotal = BigInteger.valueOf(totalAfter)
                        .multiply(BigInteger.valueOf(charge.providerShare))
                        .divide(BigInteger.valueOf(charge.amount))
                        .longValueExact();
                providerClawback = Math.max(0L, Math.min(charge.providerShare - charge.providerRefunded,
                        targetProviderTotal - charge.providerRefunded));
                long targetPlatformTotal = BigInteger.valueOf(totalAfter)
                        .multiply(BigInteger.valueOf(charge.platformShare))
                        .divide(BigInteger.valueOf(charge.amount))
                        .longValueExact();
                platformClawback = Math.max(0L, Math.min(charge.platformShare - charge.platformRefunded,
                        targetPlatformTotal - charge.platformRefunded));
                // Proportional combined split target avoids over-clawback when totalSplit < charge.amount
                long targetTotalSplit = BigInteger.valueOf(totalAfter)
                        .multiply(BigInteger.valueOf(totalSplit))
                        .divide(BigInteger.valueOf(charge.amount))
                        .longValueExact();
                long splitClawbackRemainder = Math.subtractExact(
                        targetTotalSplit,
                        Math.addExact(Math.addExact(charge.providerRefunded, providerClawback),
                                Math.addExact(charge.platformRefunded, platformClawback)));
                if (splitClawbackRemainder > 0) {
                    long provRoom = charge.providerShare - (charge.providerRefunded + providerClawback);
                    long addProv = Math.min(provRoom, splitClawbackRemainder);
                    providerClawback = Math.addExact(providerClawback, addProv);
                    splitClawbackRemainder -= addProv;
                    if (splitClawbackRemainder > 0) {
                        long platRoom = charge.platformShare - (charge.platformRefunded + platformClawback);
                        platformClawback = Math.addExact(platformClawback, Math.min(platRoom, splitClawbackRemainder));
                    }
                }
            }

            // Precompute all target balances and build entries BEFORE any state mutation
            AccountState payer = stateOf(charge.accountId, charge.currency);
            long nextPayerRefunded = Math.addExact(payer.refunded, amount);
            long nextProvRefunded = Math.addExact(charge.providerRefunded, providerClawback);
            long nextPlatRefunded = Math.addExact(charge.platformRefunded, platformClawback);

            Map<AccountKey, Long> chargeDeltas = new LinkedHashMap<>();
            if (providerClawback > 0 && !charge.providerId.isEmpty()) {
                chargeDeltas.merge(new AccountKey(charge.providerId, charge.currency), providerClawback, Math::addExact);
            }
            if (platformClawback > 0 && !charge.platformId.isEmpty()) {
                chargeDeltas.merge(new AccountKey(charge.platformId, charge.currency), platformClawback, Math::addExact);
            }
            Map<AccountKey, Long> nextChargedMap = new LinkedHashMap<>();
            for (var e : chargeDeltas.entrySet()) {
                AccountState target = accounts.get(e.getKey());
                long cur = target == null ? 0L : target.charged;
                nextChargedMap.put(e.getKey(), Math.addExact(cur, e.getValue()));
            }

            List<LedgerEntry> staged = new ArrayList<>();
            committed = buildEntry(refundEventId, LedgerEntry.KIND_REFUND, charge.category, charge.accountId, "",
                    charge.subjectId, charge.correlationId, amount, charge.currency,
                    reason == null || reason.isBlank() ? "refund " + originalEventId : reason, at);
            staged.add(committed);
            if (providerClawback > 0 && !charge.providerId.isEmpty()) {
                staged.add(buildEntry(refundEventId + ":provider:clawback", LedgerEntry.KIND_CLAWBACK,
                        charge.category, charge.providerId, charge.accountId, charge.subjectId, charge.correlationId,
                        providerClawback, charge.currency, "refund clawback: " + originalEventId, at));
            }
            if (platformClawback > 0 && !charge.platformId.isEmpty()) {
                staged.add(buildEntry(refundEventId + ":platform:clawback", LedgerEntry.KIND_CLAWBACK,
                        charge.category, charge.platformId, charge.accountId, charge.subjectId, charge.correlationId,
                        platformClawback, charge.currency, "refund clawback: " + originalEventId, at));
            }

            // Commit phase
            charge.refunded = totalAfter;
            charge.providerRefunded = nextProvRefunded;
            charge.platformRefunded = nextPlatRefunded;
            payer.refunded = nextPayerRefunded;
            for (var e : nextChargedMap.entrySet()) {
                stateOf(e.getKey().accountId(), e.getKey().currency()).charged = e.getValue();
            }
            journal.addAll(staged);
            committedEntries = List.copyOf(staged);
            refundsByRef.put(refundEventId, new RefundIdempotency(originalEventId, amount, committed));
        }
        notifyListeners(committedEntries);
        return committed;
    }

    @Override
    public synchronized AccountBalance balance(String accountId, String currency) {
        requireNonBlank(accountId, "accountId");
        BillingEvent.validateCurrency(currency);
        AccountKey key = new AccountKey(accountId, currency);
        AccountState state = accounts.get(key);
        return state == null
                ? new AccountBalance(accountId, currency, 0, 0, 0, 0, 0, 0)
                : state.snapshot(key);
    }

    @Override
    public synchronized BillingStatement statement(String accountId, String currency, Instant from, Instant to, Instant generatedAt) {
        requireNonBlank(accountId, "accountId");
        BillingEvent.validateCurrency(currency);
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(generatedAt, "generatedAt");

        List<LedgerEntry> matched = new ArrayList<>();
        for (LedgerEntry entry : journal) {
            if (entry.accountId().equals(accountId)
                    && entry.currency().equals(currency)
                    && !entry.at().isBefore(from)
                    && !entry.at().isAfter(to)) {
                matched.add(entry);
            }
        }
        return summarize(accountId, currency, matched, from, to, generatedAt, false,
                balance(accountId, currency).held());
    }

    @Override
    public synchronized BillingStatement statementByCorrelation(String correlationId, String currency, Instant generatedAt) {
        requireNonBlank(correlationId, "correlationId");
        BillingEvent.validateCurrency(currency);
        Objects.requireNonNull(generatedAt, "generatedAt");

        List<LedgerEntry> matched = new ArrayList<>();
        Instant min = null;
        Instant max = null;
        for (LedgerEntry entry : journal) {
            if (entry.correlationId().equals(correlationId) && entry.currency().equals(currency)) {
                matched.add(entry);
                if (min == null || entry.at().isBefore(min)) {
                    min = entry.at();
                }
                if (max == null || entry.at().isAfter(max)) {
                    max = entry.at();
                }
            }
        }
        long openHeld = 0L;
        for (HoldRecord h : holdsById.values()) {
            if (!h.closed && correlationId.equals(h.correlationId) && currency.equals(h.currency)) {
                openHeld = Math.addExact(openHeld, h.amount);
            }
        }
        Instant start = min == null ? generatedAt : min;
        Instant end = max == null ? generatedAt : max;
        return summarize(correlationId, currency, matched, start, end, generatedAt, true, openHeld);
    }

    @Override
    public synchronized List<LedgerEntry> entries() {
        return List.copyOf(journal);
    }

    @Override
    public synchronized List<LedgerEntry> entriesByCorrelation(String correlationId) {
        requireNonBlank(correlationId, "correlationId");
        List<LedgerEntry> out = new ArrayList<>();
        for (LedgerEntry entry : journal) {
            if (entry.correlationId().equals(correlationId)) {
                out.add(entry);
            }
        }
        return List.copyOf(out);
    }

    @Override
    public synchronized Optional<ChargeSummary> findCharge(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            return Optional.empty();
        }
        ChargeRecord r = chargeRecords.get(eventId);
        if (r == null) {
            return Optional.empty();
        }
        return Optional.of(new ChargeSummary(r.eventId, r.accountId, r.currency, r.amount, r.refunded));
    }

    @Override
    public void addListener(BillingListener listener) {
        listeners.add(Objects.requireNonNull(listener, "listener"));
    }

    private record SplitAmounts(String provider, long providerShare, String platform, long platformFee) {}

    private static String normalizeOptionalAccount(String accountId) {
        return accountId == null || accountId.isBlank() ? "" : accountId;
    }

    private static SplitAmounts computeSplits(String providerId, String platformAccountId,
                                              int platformFeeBps, long amount) {
        String provider = normalizeOptionalAccount(providerId);
        String platform = normalizeOptionalAccount(platformAccountId);
        long platformFee = 0L;
        if (platformFeeBps > 0 && !platform.isEmpty()) {
            platformFee = BigInteger.valueOf(amount)
                    .multiply(BigInteger.valueOf(platformFeeBps))
                    .divide(BigInteger.valueOf(MAX_FEE_BPS))
                    .longValueExact();
        }
        long providerShare = provider.isEmpty() ? 0L : Math.subtractExact(amount, platformFee);
        return new SplitAmounts(provider, providerShare, platform, platformFee);
    }

    private void stageSplits(String eventId, String category, String payerAccount, SplitAmounts splits,
                             String subjectId, String correlationId, String currency, String description,
                             Instant at, List<LedgerEntry> staged) {
        if (splits.providerShare > 0 && !splits.provider.isEmpty()) {
            staged.add(buildEntry(eventId + ":provider", LedgerEntry.KIND_SPLIT, category, splits.provider, payerAccount,
                    subjectId, correlationId, splits.providerShare, currency, "provider payout: " + description, at));
        }
        if (splits.platformFee > 0 && !splits.platform.isEmpty()) {
            staged.add(buildEntry(eventId + ":platform", LedgerEntry.KIND_SPLIT, category, splits.platform, payerAccount,
                    subjectId, correlationId, splits.platformFee, currency, "platform fee: " + description, at));
        }
    }

    private BillingStatement summarize(String subjectId, String currency, List<LedgerEntry> matched,
                                       Instant from, Instant to, Instant generatedAt,
                                       boolean byCorrelation, long openHeld) {
        long credited = 0;
        long charged = 0;
        long refunded = 0;
        Map<String, Long> byCategory = new LinkedHashMap<>();

        for (LedgerEntry entry : matched) {
            switch (entry.entryKind()) {
                case LedgerEntry.KIND_CREDIT -> credited = Math.addExact(credited, entry.amount());
                case LedgerEntry.KIND_SPLIT -> {
                    if (!byCorrelation) {
                        credited = Math.addExact(credited, entry.amount());
                    }
                }
                case LedgerEntry.KIND_CHARGE -> {
                    charged = Math.addExact(charged, entry.amount());
                    byCategory.merge(entry.category(), entry.amount(), Math::addExact);
                }
                case LedgerEntry.KIND_CLAWBACK -> {
                    if (!byCorrelation) {
                        charged = Math.addExact(charged, entry.amount());
                    }
                }
                case LedgerEntry.KIND_REFUND -> {
                    refunded = Math.addExact(refunded, entry.amount());
                    byCategory.merge(entry.category(), -entry.amount(), Math::addExact);
                }
                default -> { }
            }
        }
        long netCharges = Math.max(0L, Math.subtractExact(charged, refunded));
        long netDue = Math.max(0L, Math.subtractExact(netCharges, credited));
        return new BillingStatement(BillingStatement.VERSION, subjectId, currency, credited, charged, openHeld, refunded,
                netDue, byCategory, matched, from, to, generatedAt);
    }

    private static void validateCategory(String category) {
        if (!LedgerEntry.CATEGORIES.contains(category)) {
            throw new IllegalArgumentException("category must be one of " + LedgerEntry.CATEGORIES + ": " + category);
        }
    }

    private AccountState stateOf(String accountId, String currency) {
        return accounts.computeIfAbsent(new AccountKey(accountId, currency), k -> new AccountState());
    }

    private LedgerEntry buildEntry(String eventId, String kind, String category, String accountId, String counterpartyId,
                                   String subjectId, String correlationId, long amount, String currency,
                                   String description, Instant at) {
        String id = "le-" + seq.incrementAndGet();
        return new LedgerEntry(LedgerEntry.VERSION, id, eventId, kind, category, accountId,
                counterpartyId, subjectId, correlationId, amount, currency, description, at);
    }

    private LedgerEntry append(String eventId, String kind, String category, String accountId, String counterpartyId,
                               String subjectId, String correlationId, long amount, String currency,
                               String description, Instant at) {
        LedgerEntry entry = buildEntry(eventId, kind, category, accountId, counterpartyId, subjectId, correlationId,
                amount, currency, description, at);
        journal.add(entry);
        return entry;
    }

    private void notifyListeners(List<LedgerEntry> committed) {
        if (committed.isEmpty() || listeners.isEmpty()) {
            return;
        }
        for (LedgerEntry entry : committed) {
            for (BillingListener listener : listeners) {
                try {
                    listener.onEntry(entry);
                } catch (RuntimeException ignored) {
                    // Isolate listener failures so committed ledger writes and remaining listeners are unaffected
                }
            }
        }
    }

    private static void requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }

    private static void validatePositiveOrZero(long amount, String name) {
        if (amount < 0) {
            throw new IllegalArgumentException(name + " must not be negative: " + amount);
        }
    }

    private static void validateFeeBps(int feeBps) {
        if (feeBps < 0 || feeBps > MAX_FEE_BPS) {
            throw new IllegalArgumentException("platformFeeBps must be between 0 and " + MAX_FEE_BPS + ": " + feeBps);
        }
    }
}
