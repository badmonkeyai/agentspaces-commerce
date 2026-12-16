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

import java.time.Instant;

/**
 * Callback SPI invoked by an agent runtime, gateway, or task executor when billable runtime compute occurs.
 *
 * <p>Implementations rate and account the caller-reported {@link ComputeUsage} quantities without performing
 * telemetry scraping or background monitoring.
 */
public interface RuntimeComputeBillingCallback {

    /** Accounts a reported runtime compute usage slice directly against the payer account. */
    BillingReceipt onComputeUsage(ComputeContext context, ComputeUsage usage, Instant at);

    /**
     * Pre-invocation reserve-before-invoke gate: holds {@code estimatedMaxAmount} minor units before executing an
     * agent call or paid task. Returns {@code accepted = false} when available balance + credit limit is insufficient.
     */
    BillingReceipt onInvocationStarted(ComputeContext context, long estimatedMaxAmount, Instant at);

    /**
     * Settles an invocation against an optional {@code holdId}, rating {@code actualUsage} (plus any configured flat
     * invocation/task fee), applying provider/platform splits, and releasing any unused portion of the hold.
     */
    BillingReceipt onInvocationCompleted(ComputeContext context, String holdId, ComputeUsage actualUsage, Instant at);

    /**
     * Finalizes a failed invocation: when {@code billable} is {@code false}, releases {@code holdId} with zero charge;
     * when {@code billable} is {@code true}, settles {@code actualUsage} and releases the remainder.
     */
    BillingReceipt onInvocationFailed(ComputeContext context, String holdId, boolean billable,
                                      ComputeUsage actualUsage, Instant at);
}
