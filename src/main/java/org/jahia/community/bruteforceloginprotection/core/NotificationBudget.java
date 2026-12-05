package org.jahia.community.bruteforceloginprotection.core;

import java.util.function.LongSupplier;

/**
 * Caps how many notifications one channel sends on this node per fixed time window. Each ban
 * stays enforced and audited whatever the budget says; only the outbound message is skipped.
 */
public final class NotificationBudget {

    private final int maxPerWindow;
    private final long windowMs;
    private final LongSupplier clock;

    private long windowStart;
    private int used;
    private boolean refusalReported;

    public NotificationBudget(int maxPerWindow, long windowMs) {
        this(maxPerWindow, windowMs, System::currentTimeMillis);
    }

    NotificationBudget(int maxPerWindow, long windowMs, LongSupplier clock) {
        if (maxPerWindow < 1 || windowMs < 1) {
            throw new IllegalArgumentException("maxPerWindow and windowMs must be positive");
        }
        this.maxPerWindow = maxPerWindow;
        this.windowMs = windowMs;
        this.clock = clock;
        this.windowStart = clock.getAsLong();
    }

    /** Takes one slot of the current window. Returns {@code false} when the window is used up. */
    public synchronized boolean tryAcquire() {
        rollWindow();
        if (used >= maxPerWindow) {
            return false;
        }
        used++;
        return true;
    }

    /** Returns {@code true} once per window, the first time a caller reports a refused slot. */
    public synchronized boolean shouldReportRefusal() {
        rollWindow();
        if (refusalReported) {
            return false;
        }
        refusalReported = true;
        return true;
    }

    public int getMaxPerWindow() {
        return maxPerWindow;
    }

    private void rollWindow() {
        long now = clock.getAsLong();
        if (now - windowStart >= windowMs) {
            windowStart = now;
            used = 0;
            refusalReported = false;
        }
    }
}
