/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.jpa;

import org.keycloak.Config;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * SPI factory for {@link AgentTrustJpaEntityProvider}. Registered via
 * {@code META-INF/services/org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory}.
 *
 * <p>At Keycloak startup the JPA layer scans every JpaEntityProviderFactory
 * for entities to add to the persistence unit, and runs every named
 * Liquibase changelog. That gives us auto-migration without any admin
 * intervention beyond dropping the jar into {@code /opt/keycloak/providers}.
 */
public class AgentTrustJpaEntityProviderFactory implements JpaEntityProviderFactory {

    public static final String ID = AgentTrustJpaEntityProvider.FACTORY_ID;

    @Override
    public JpaEntityProvider create(KeycloakSession session) {
        return new AgentTrustJpaEntityProvider();
    }

    @Override public void init(Config.Scope config) { /* no-op */ }
    @Override public void postInit(KeycloakSessionFactory factory) { /* no-op */ }
    @Override public void close() { /* no-op */ }

    @Override
    public String getId() {
        return ID;
    }
}
