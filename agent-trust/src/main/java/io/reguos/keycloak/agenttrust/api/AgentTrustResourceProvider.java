/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.api;

import io.reguos.keycloak.agenttrust.AuditEventListener;
import io.reguos.keycloak.agenttrust.DelegationService;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

import java.time.Clock;

/**
 * Per-request provider that hands the JAX-RS engine a configured
 * {@link AgentTrustResource}.
 *
 * <p>v0.2: the {@link DelegationService} is now constructed per request
 * because it holds a {@link KeycloakSession}-bound JPA EntityManager. The
 * factory still keeps a single {@link AuditEventListener} so the audit
 * ring is shared across requests (the ring backs {@code GET /audit}). All
 * persistent storage of grants is in the realm's JPA datasource and so is
 * already cluster-safe.
 */
public class AgentTrustResourceProvider implements RealmResourceProvider {

    private final KeycloakSession session;
    private final AuditEventListener auditSink;

    public AgentTrustResourceProvider(KeycloakSession session, AuditEventListener auditSink) {
        this.session = session;
        this.auditSink = auditSink;
    }

    @Override
    public Object getResource() {
        DelegationService svc = new DelegationService(session, Clock.systemUTC(), auditSink);
        return new AgentTrustResource(session, svc, auditSink);
    }

    @Override
    public void close() {
        // No resources to release here; the EntityManager is owned by the
        // JpaConnectionProvider and closed by the Keycloak session lifecycle.
    }
}
