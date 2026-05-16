/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.api;

import io.reguos.keycloak.agenttrust.AuditEventListener;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/**
 * Factory for the {@code agent-trust} JAX-RS realm resource. Mounts the
 * resource at {@code /realms/{realm}/agent-trust}. Registered via
 * {@code META-INF/services/org.keycloak.services.resource.RealmResourceProviderFactory}.
 *
 * <p>v0.2: persistent state moved to JPA; the factory only retains a shared
 * {@link AuditEventListener} so the in-memory audit ring stays consistent
 * across requests on the same node. The DelegationService itself is now
 * created per request from the per-request KeycloakSession (it needs a
 * session to obtain the JPA EntityManager).
 */
public class AgentTrustResourceProviderFactory implements RealmResourceProviderFactory {

    public static final String ID = "agent-trust";

    private final AuditEventListener sink = new AuditEventListener();

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new AgentTrustResourceProvider(session, sink);
    }

    @Override public void init(Config.Scope config) { /* no-op */ }
    @Override public void postInit(KeycloakSessionFactory factory) { /* no-op */ }
    @Override public void close() { /* no-op */ }

    @Override
    public String getId() {
        return ID;
    }
}
