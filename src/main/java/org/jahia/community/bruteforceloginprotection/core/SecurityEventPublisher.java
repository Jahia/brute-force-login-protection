package org.jahia.community.bruteforceloginprotection.core;

import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.usermanager.JahiaUser;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.osgi.service.component.annotations.ReferencePolicyOption;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Posts the bans of the module on the OSGi event bus, for a module that keeps a security log, such as
 * Security Event Log. The topic is {@value #TOPIC_PREFIX} followed by the event type.
 *
 * <p>The delivery is asynchronous, and nobody has to listen: with no consumer the event is dropped.
 * A failure to post never reaches the caller, because the protection matters more than its record.
 * An event never holds the username of a failed login, because users sometimes type a password there.</p>
 *
 * <p>A failed login is not posted: Jahia itself reports it. A blocked address is posted at the rate of
 * the audit log of the module, see {@link BlocklistService#onBlocked}.</p>
 */
@Component(immediate = true, service = SecurityEventPublisher.class)
public class SecurityEventPublisher {

    public static final String TOPIC_PREFIX = "org/jahia/community/security/audit/";
    public static final String IP_BANNED = "IP_BANNED";
    public static final String IP_UNBANNED = "IP_UNBANNED";
    public static final String IP_BANS_CLEARED = "IP_BANS_CLEARED";
    public static final String IP_BLOCKED = "IP_BLOCKED";

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityEventPublisher.class);

    private static final String CATEGORY = "brute-force";
    private static final String OUTCOME_SUCCESS = "success";
    private static final String OUTCOME_FAILURE = "failure";
    private static final String OUTCOME_DENIED = "denied";
    private static final String TRIGGER_AUTOMATIC = "automatic";
    private static final String TRIGGER_MANUAL = "manual";
    private static final String TRIGGER_EXPIRED = "expired";

    private static final String ACTOR = "actor";
    private static final String TARGET = "target";
    private static final String SOURCE_IP = "sourceIp";
    private static final String REASON = "reason";
    private static final String TRIGGER = "trigger";
    private static final String JAIL = "jail";

    private static final long MILLIS_PER_SECOND = 1000L;

    private final AtomicReference<EventAdmin> eventAdmin = new AtomicReference<>();

    private final Supplier<String> currentUser;

    public SecurityEventPublisher() {
        this.currentUser = SecurityEventPublisher::currentUserName;
    }

    /** Test constructor with injectable collaborators. */
    SecurityEventPublisher(EventAdmin eventAdmin, Supplier<String> currentUser) {
        this.eventAdmin.set(eventAdmin);
        this.currentUser = currentUser;
    }

    // OPTIONAL: bans must work even if the event bus is not there.
    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC,
            policyOption = ReferencePolicyOption.GREEDY)
    public void bindEventAdmin(EventAdmin service) {
        eventAdmin.set(service);
    }

    /** Clears the service only if it is still this one: OSGi can give the new one before it takes the old one away. */
    public void unbindEventAdmin(EventAdmin service) {
        eventAdmin.compareAndSet(service, null);
    }

    /** The module banned an address that failed to log in too often. */
    public void ipBanned(BannedIp ban) {
        Map<String, Object> properties = banProperties(ban, TRIGGER_AUTOMATIC);
        put(properties, SOURCE_IP, ban.getIp());
        put(properties, "failureSource", ban.getSourceName());
        post(IP_BANNED, OUTCOME_SUCCESS, properties);
    }

    /** An administrator banned an address. */
    public void ipBannedManually(BannedIp ban) {
        Map<String, Object> properties = banProperties(ban, TRIGGER_MANUAL);
        put(properties, ACTOR, administrator());
        post(IP_BANNED, OUTCOME_SUCCESS, properties);
    }

    /**
     * The periodic sweep removed a ban that is over. The shared map also drops a ban by itself, with
     * no event: the field {@code bannedUntil} of {@link #IP_BANNED} is the reliable end of a ban.
     */
    public void banExpired(BannedIp ban) {
        Map<String, Object> properties = new HashMap<>();
        put(properties, TARGET, ban.getIp());
        put(properties, JAIL, ban.getJailName());
        put(properties, TRIGGER, TRIGGER_EXPIRED);
        post(IP_UNBANNED, OUTCOME_SUCCESS, properties);
    }

    /**
     * An administrator removed the ban of an address.
     *
     * @param complete false when the stored copy of the ban stays, and can come back at the next start
     */
    public void ipUnbannedManually(BannedIp ban, boolean complete) {
        Map<String, Object> properties = new HashMap<>();
        put(properties, ACTOR, administrator());
        put(properties, TARGET, ban.getIp());
        put(properties, TRIGGER, TRIGGER_MANUAL);
        put(properties, JAIL, ban.getJailName());
        post(IP_UNBANNED, complete ? OUTCOME_SUCCESS : OUTCOME_FAILURE, properties);
    }

    /** An administrator removed every ban and every failure count at once. */
    public void bansCleared(int clearedBans, boolean complete) {
        Map<String, Object> properties = new HashMap<>();
        put(properties, ACTOR, administrator());
        properties.put("clearedBans", clearedBans);
        post(IP_BANS_CLEARED, complete ? OUTCOME_SUCCESS : OUTCOME_FAILURE, properties);
    }

    /** The module refused a request that came from an address of the blocklist. */
    public void ipBlocked(String ip, String reason) {
        Map<String, Object> properties = new HashMap<>();
        put(properties, TARGET, ip);
        put(properties, SOURCE_IP, ip);
        put(properties, REASON, reason);
        post(IP_BLOCKED, OUTCOME_DENIED, properties);
    }

    private static Map<String, Object> banProperties(BannedIp ban, String trigger) {
        Map<String, Object> properties = new HashMap<>();
        put(properties, TARGET, ban.getIp());
        put(properties, REASON, ban.getReason());
        put(properties, TRIGGER, trigger);
        put(properties, JAIL, ban.getJailName());
        properties.put("banCount", ban.getBanCount());
        properties.put("durationSeconds", (ban.getBannedUntil() - ban.getBannedAt()) / MILLIS_PER_SECOND);
        properties.put("bannedUntil", Instant.ofEpochMilli(ban.getBannedUntil()).toString());
        return properties;
    }

    /** Leaves out a missing value, and removes the control characters of a value that a person or a client gave. */
    private static void put(Map<String, Object> properties, String name, String value) {
        if (value != null && !value.isEmpty()) {
            properties.put(name, AuditLogger.sanitize(value));
        }
    }

    private void post(String type, String outcome, Map<String, Object> properties) {
        EventAdmin admin = eventAdmin.get();
        if (admin == null) {
            return;
        }
        properties.put("category", CATEGORY);
        properties.put("outcome", outcome);
        try {
            admin.postEvent(new Event(TOPIC_PREFIX + type, properties));
        } catch (RuntimeException e) {
            LOGGER.warn("BFLP: cannot post the security event {}: {}", type, e.toString());
        }
    }

    /** @return the name of the user of this thread, or null when there is none or it cannot be read */
    private String administrator() {
        try {
            return currentUser.get();
        } catch (RuntimeException e) {
            LOGGER.warn("BFLP: cannot read the current user for a security event: {}", e.toString());
            return null;
        }
    }

    private static String currentUserName() {
        JahiaUser user = JCRSessionFactory.getInstance().getCurrentUser();
        return user == null ? null : user.getName();
    }
}
