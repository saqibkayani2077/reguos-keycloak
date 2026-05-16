/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import java.util.List;

/**
 * Pluggable destination for audit events. The default production
 * implementation is {@link AuditEventListener}, which translates each
 * AuditEvent into a Keycloak {@code Event} of type {@code agent-trust.*}
 * and emits structured JSON via stdout (demo) or to Splunk/Datadog (prod).
 *
 * <p>Tests use {@link InMemoryAuditSink}.
 */
public interface AuditSink {
    void record(AuditEvent event);

    /** Read back all events (intended for the GET /audit endpoint and tests). */
    List<AuditEvent> events();
}
