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

/**
 * Deployment and runtime compute billing callbacks and accounting for AgentSpaces commerce.
 *
 * <p>This package defines canonical CBOR billing records ({@link ai.badmonkey.agentspaces.commerce.billing.BillingEvent},
 * {@link ai.badmonkey.agentspaces.commerce.billing.RateCard}, {@link ai.badmonkey.agentspaces.commerce.billing.LedgerEntry},
 * {@link ai.badmonkey.agentspaces.commerce.billing.BillingStatement}), pure lifecycle callback interfaces
 * ({@link ai.badmonkey.agentspaces.commerce.billing.DeploymentBillingCallback} and
 * {@link ai.badmonkey.agentspaces.commerce.billing.RuntimeComputeBillingCallback}), and hold-aware,
 * idempotent accounting ({@link ai.badmonkey.agentspaces.commerce.billing.BillingLedger},
 * {@link ai.badmonkey.agentspaces.commerce.billing.InMemoryBillingLedger},
 * {@link ai.badmonkey.agentspaces.commerce.billing.BillingAccountant}).
 *
 * <p>Monitoring and telemetry collection are deliberately outside this package: hosts and runtimes report
 * deployment intervals and compute quantities through the callbacks, and this package rates and accounts them.
 */
package ai.badmonkey.agentspaces.commerce.billing;
