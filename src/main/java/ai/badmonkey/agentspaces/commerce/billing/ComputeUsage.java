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

/**
 * Caller-reported runtime compute quantities passed into {@link RuntimeComputeBillingCallback}.
 *
 * <p>This is a pure accounting value object; no monitoring or OS/JVM metric collection occurs here.
 */
public record ComputeUsage(
        long cpuMillis,
        long memoryMbSeconds,
        long gpuSeconds,
        long tokens,
        long invocations,
        long bytes) {

    public static final ComputeUsage ZERO = new ComputeUsage(0, 0, 0, 0, 0, 0);

    public ComputeUsage {
        if (cpuMillis < 0 || memoryMbSeconds < 0 || gpuSeconds < 0 || tokens < 0 || invocations < 0 || bytes < 0) {
            throw new IllegalArgumentException("compute usage quantities must not be negative");
        }
    }

    /** True when every usage counter is zero. */
    public boolean isZero() {
        return cpuMillis == 0 && memoryMbSeconds == 0 && gpuSeconds == 0
                && tokens == 0 && invocations == 0 && bytes == 0;
    }

    /** Exact sum of two usage reports. */
    public ComputeUsage plus(ComputeUsage other) {
        return new ComputeUsage(
                Math.addExact(cpuMillis, other.cpuMillis),
                Math.addExact(memoryMbSeconds, other.memoryMbSeconds),
                Math.addExact(gpuSeconds, other.gpuSeconds),
                Math.addExact(tokens, other.tokens),
                Math.addExact(invocations, other.invocations),
                Math.addExact(bytes, other.bytes));
    }
}
