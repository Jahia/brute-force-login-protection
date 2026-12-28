package org.jahia.community.bruteforceloginprotection.core;

import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventAdmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Unit tests for {@link SecurityEventPublisher}: the topic, the fields and the failure behaviour. */
public class SecurityEventPublisherTest {

    private static final String TOPIC = "org/jahia/community/security/audit/";
    private static final String IP = "203.0.113.42";
    private static final long BANNED_AT = 1_700_000_000_000L;

    private EventAdmin eventAdmin;
    private SecurityEventPublisher publisher;

    @Before
    public void setUp() {
        eventAdmin = mock(EventAdmin.class);
        publisher = new SecurityEventPublisher(eventAdmin, () -> "root");
    }

    private Event posted() {
        ArgumentCaptor<Event> event = ArgumentCaptor.forClass(Event.class);
        verify(eventAdmin).postEvent(event.capture());
        return event.getValue();
    }

    private static BannedIp ban(String source, String reason) {
        return new BannedIp(IP, "login", source, BANNED_AT, BANNED_AT + 600_000L, 3, reason);
    }

    @Test
    public void automaticBanNamesTheAddressAndTheEndOfTheBan() {
        publisher.ipBanned(ban("auth-valve", "Exceeded 5 failures in 60s window"));

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_BANNED");
        assertThat(event.getProperty("category")).isEqualTo("brute-force");
        assertThat(event.getProperty("outcome")).isEqualTo("success");
        assertThat(event.getProperty("target")).isEqualTo(IP);
        assertThat(event.getProperty("sourceIp")).isEqualTo(IP);
        assertThat(event.getProperty("reason")).isEqualTo("Exceeded 5 failures in 60s window");
        assertThat(event.getProperty("trigger")).isEqualTo("automatic");
        assertThat(event.getProperty("jail")).isEqualTo("login");
        assertThat(event.getProperty("failureSource")).isEqualTo("auth-valve");
        assertThat(event.getProperty("banCount")).isEqualTo(3);
        assertThat(event.getProperty("durationSeconds")).isEqualTo(600L);
        assertThat(event.getProperty("bannedUntil")).isEqualTo("2023-11-14T22:23:20Z");
        // The client of a failed login is not a user: the current user of the thread must not be named.
        assertThat(event.containsProperty("actor")).isFalse();
    }

    @Test
    public void manualBanNamesTheAdministratorAndNoSourceAddress() {
        publisher.ipBannedManually(ban("manual", "abuse"));

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_BANNED");
        assertThat(event.getProperty("actor")).isEqualTo("root");
        assertThat(event.getProperty("target")).isEqualTo(IP);
        assertThat(event.getProperty("trigger")).isEqualTo("manual");
        // The banned address did not send the request of the administrator.
        assertThat(event.containsProperty("sourceIp")).isFalse();
        assertThat(event.containsProperty("failureSource")).isFalse();
    }

    @Test
    public void expiredBanHasNoActor() {
        publisher.banExpired(ban("auth-valve", "r"));

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_UNBANNED");
        assertThat(event.getProperty("trigger")).isEqualTo("expired");
        assertThat(event.getProperty("target")).isEqualTo(IP);
        assertThat(event.getProperty("jail")).isEqualTo("login");
        assertThat(event.containsProperty("actor")).isFalse();
    }

    @Test
    public void manualUnbanNamesTheAdministratorAndTheJail() {
        publisher.ipUnbannedManually(ban("auth-valve", "r"), true);

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_UNBANNED");
        assertThat(event.getProperty("actor")).isEqualTo("root");
        assertThat(event.getProperty("trigger")).isEqualTo("manual");
        assertThat(event.getProperty("outcome")).isEqualTo("success");
        assertThat(event.getProperty("jail")).isEqualTo("login");
    }

    @Test
    public void manualUnbanThatCanComeBackIsAFailure() {
        publisher.ipUnbannedManually(ban("auth-valve", "r"), false);

        assertThat(posted().getProperty("outcome")).isEqualTo("failure");
    }

    @Test
    public void clearedBansGiveTheOutcome() {
        publisher.bansCleared(12, false);

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_BANS_CLEARED");
        assertThat(event.getProperty("actor")).isEqualTo("root");
        assertThat(event.getProperty("clearedBans")).isEqualTo(12);
        assertThat(event.getProperty("outcome")).isEqualTo("failure");
    }

    @Test
    public void keepsTheNewBusWhenTheOldOneLeavesAfterwards() {
        EventAdmin newBus = org.mockito.Mockito.mock(EventAdmin.class);
        publisher.bindEventAdmin(newBus);
        publisher.unbindEventAdmin(eventAdmin);

        publisher.bansCleared(1, true);

        org.mockito.Mockito.verify(newBus).postEvent(org.mockito.ArgumentMatchers.any());
        publisher.unbindEventAdmin(newBus);
        publisher.bansCleared(1, true);
        org.mockito.Mockito.verifyNoMoreInteractions(newBus);
    }

    @Test
    public void blockedAddressIsDenied() {
        publisher.ipBlocked(IP, BlocklistService.REASON_TOR);

        Event event = posted();
        assertThat(event.getTopic()).isEqualTo(TOPIC + "IP_BLOCKED");
        assertThat(event.getProperty("outcome")).isEqualTo("denied");
        assertThat(event.getProperty("sourceIp")).isEqualTo(IP);
        assertThat(event.getProperty("target")).isEqualTo(IP);
        assertThat(event.getProperty("reason")).isEqualTo("tor-exit");
    }

    @Test
    public void controlCharactersNeverReachTheEvent() {
        publisher.ipBannedManually(ban("manual", "line one\r\nline two"));

        assertThat((String) posted().getProperty("reason")).doesNotContain("\r").doesNotContain("\n");
    }

    @Test
    public void unknownAdministratorIsLeftOut() {
        publisher = new SecurityEventPublisher(eventAdmin, () -> null);

        publisher.bansCleared(0, true);

        assertThat(posted().containsProperty("actor")).isFalse();
    }

    @Test
    public void failureOfTheEventBusNeverReachesTheCaller() {
        doThrow(new IllegalStateException("stopped")).when(eventAdmin).postEvent(any());

        assertThatCode(() -> publisher.ipBlocked(IP, "static-blocklist")).doesNotThrowAnyException();
    }

    @Test
    public void failureToReadTheAdministratorKeepsTheEvent() {
        publisher = new SecurityEventPublisher(eventAdmin, () -> {
            throw new IllegalStateException("no session factory");
        });

        publisher.ipUnbannedManually(ban("auth-valve", "r"), true);

        assertThat(posted().containsProperty("actor")).isFalse();
    }

    @Test
    public void nothingIsPostedWithoutAnEventBus() {
        publisher = new SecurityEventPublisher(null, () -> "root");

        assertThatCode(() -> publisher.ipBlocked(IP, "static-blocklist")).doesNotThrowAnyException();
        verify(eventAdmin, never()).postEvent(any());
    }
}
