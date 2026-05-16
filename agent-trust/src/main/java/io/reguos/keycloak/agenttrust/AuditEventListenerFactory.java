/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * SPI factory for {@link AuditEventListener}. Registered via
 * {@code META-INF/services/org.keycloak.events.EventListenerProviderFactory}.
 *
 * <p>Enable per realm via Admin Console -> Events -> Config -> Event Listeners
 * (add {@code agent-trust-audit}).
 */
public class AuditEventListenerFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "agent-trust-audit";

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new AuditEventListener();
    }

    @Override public void init(Config.Scope config) { /* no-op */ }
    @Override public void postInit(KeycloakSessionFactory factory) { /* no-op */ }
    @Override public void close() { /* no-op */ }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
