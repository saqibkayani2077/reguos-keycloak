/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * In-memory {@link AuditSink} used by tests and as the demo fallback when
 * the EventListener SPI is not wired. Production deployments should use
 * {@link AuditEventListener} instead so events flow into the realm's
 * existing event pipeline.
 */
public class InMemoryAuditSink implements AuditSink {

    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void record(AuditEvent event) {
        events.add(event);
    }

    @Override
    public List<AuditEvent> events() {
        return List.copyOf(events);
    }
}
