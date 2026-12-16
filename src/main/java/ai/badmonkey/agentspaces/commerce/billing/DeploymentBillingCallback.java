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

import java.time.Duration;
import java.time.Instant;

/**
 * Callback SPI invoked by a deployment host or orchestrator (e.g. a card host, Kubernetes operator, or workflow
 * manager) at deployment lifecycle boundaries.
 *
 * <p>Implementations perform quoting, budget-hold gating, and accounting only; they do not run background monitors.
 */
public interface DeploymentBillingCallback {

    /**
     * Pre-deploy authorization gate: optionally reserves {@code reserveAmount} minor units (or a flat deploy fee when
     * {@code reserveAmount == 0} and configured on the rate card) before the workload is placed.
     */
    BillingReceipt onDeployRequested(DeploymentContext context, long reserveAmount, Instant at);

    /** Called once the deployment is active; charges any configured flat activation fee. */
    BillingReceipt onDeploymentStarted(DeploymentContext context, Instant at);

    /** Called when replica count changes; accounts for any scaling fee or elapsed pre-scale interval if reported. */
    BillingReceipt onDeploymentScaled(DeploymentContext context, int previousReplicas, int newReplicas,
                                      Duration elapsedBeforeScale, Instant at);

    /** Called by the host/scheduler to account for an active deployment interval ({@code replicas * seconds}). */
    BillingReceipt onDeploymentInterval(DeploymentContext context, Duration activeDuration, Instant at);

    /** Called when a deployment stops or drains; accounts for the final active interval and releases any open hold. */
    BillingReceipt onDeploymentStopped(DeploymentContext context, String holdId, Duration finalDuration, Instant at);
}
