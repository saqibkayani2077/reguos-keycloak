/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Dual-purpose component:
 *
 * <ul>
 *   <li>As an {@link EventListenerProvider} it is registered on the realm's
 *       Events tab so Keycloak's own login / token / admin events flow
 *       through here. v0.1 ignores them; v0.2 may correlate session events
 *       with delegation use.</li>
 *   <li>As an {@link AuditSink} it is the production destination passed to
 *       {@link DelegationService#DelegationService(java.time.Clock, AuditSink)}.
 *       Each {@link AuditEvent} is serialised to a single line of JSON on
 *       stdout, prefixed with {@code agent-trust-audit}, and retained in an
 *       in-memory ring for the {@code GET /audit} endpoint.</li>
 * </ul>
 *
 * <p>NOTE for production deployments: replace stdout with a Splunk HEC,
 * Datadog, or AWS Kinesis Firehose sink. See docs/agent-trust-spec.md
 * "Audit-log shape and retention requirement". v0.1 keeps the last 1024
 * events in memory; the realm's standard Keycloak event-store (jpa) is
 * unaffected and continues to record login/token events independently.
 */
public class AuditEventListener implements EventListenerProvider, AuditSink {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int RING_CAPACITY = 1024;

    // Process-wide ring so GET /audit can read across requests. v0.2 will
    // replace this with a JPA entity stream over the agent_trust_audit table.
    private static final List<AuditEvent> RING = new CopyOnWriteArrayList<>();

    @Override
    public void onEvent(Event event) {
        // v0.1: ignore inbound login/token events. Plumbing exists so a
        // future version can correlate session.* events with delegation use.
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // v0.1: ignore inbound admin events. See onEvent(Event) note.
    }

    @Override
    public void close() {
        // no-op; RING is process-scoped
    }

    @Override
    public void record(AuditEvent event) {
        // Ring trim - tolerant of races, exact bound is not security-critical.
        while (RING.size() >= RING_CAPACITY) {
            try {
                RING.remove(0);
            } catch (IndexOutOfBoundsException ignored) {
                break;
            }
        }
        RING.add(event);
        emit(event);
    }

    @Override
    public List<AuditEvent> events() {
        return List.copyOf(RING);
    }

    /** Visible for tests; clears the process-wide ring. */
    static void clearForTesting() {
        RING.clear();
    }

    private static void emit(AuditEvent event) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("schema", "reguos.agent_trust.audit/v1");
        payload.put("event_type", "agent_trust." + event.getType().name().toLowerCase());
        payload.put("audit_trail_id", event.getAuditTrailId());
        payload.put("grant_id", event.getGrantId());
        payload.put("agent_id", event.getAgentId());
        payload.put("principal_user_id", event.getPrincipalUserId());
        payload.put("actor_user_id", event.getActorUserId());
        payload.put("scopes", event.getScopes());
        payload.put("ts", event.getTimestamp().toString());
        try {
            // Single-line JSON keeps log shippers happy.
            System.out.println("agent-trust-audit " + MAPPER.writeValueAsString(payload));
        } catch (JsonProcessingException e) {
            System.err.println("agent-trust-audit serialisation failed: " + e.getMessage());
        }
    }
}
