package org.jahia.community.bruteforceloginprotection.core;

import org.junit.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class NotificationBudgetTest {

    private final AtomicLong clock = new AtomicLong(1_000_000L);

    @Test
    public void grantsUpToTheLimitWithinOneWindow() {
        NotificationBudget budget = new NotificationBudget(3, 60_000L, clock::get);

        assertThat(budget.tryAcquire()).isTrue();
        assertThat(budget.tryAcquire()).isTrue();
        assertThat(budget.tryAcquire()).isTrue();
        assertThat(budget.tryAcquire()).isFalse();
    }

    @Test
    public void nextWindowStartsWithAFullBudget() {
        NotificationBudget budget = new NotificationBudget(1, 60_000L, clock::get);
        assertThat(budget.tryAcquire()).isTrue();
        assertThat(budget.tryAcquire()).isFalse();

        clock.addAndGet(60_000L);

        assertThat(budget.tryAcquire()).isTrue();
    }

    @Test
    public void refusalIsReportedOncePerWindow() {
        NotificationBudget budget = new NotificationBudget(1, 60_000L, clock::get);

        assertThat(budget.shouldReportRefusal()).isTrue();
        assertThat(budget.shouldReportRefusal()).isFalse();

        clock.addAndGet(60_000L);

        assertThat(budget.shouldReportRefusal()).isTrue();
    }

    @Test
    public void rejectsANonPositiveLimit() {
        assertThatThrownBy(() -> new NotificationBudget(0, 60_000L))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
