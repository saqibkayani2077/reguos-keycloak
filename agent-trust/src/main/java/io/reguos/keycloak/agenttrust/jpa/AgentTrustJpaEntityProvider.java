/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.jpa;

import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

import java.util.List;

/**
 * Registers {@link DelegationGrantEntity} with Keycloak's shared
 * {@code keycloak} persistence unit and points the migrator at our
 * Liquibase changelog so the {@code agent_trust_delegation_grants} table is
 * auto-created/upgraded on Keycloak startup.
 *
 * <p>See the SPI contract on
 * {@link org.keycloak.connections.jpa.entityprovider.JpaEntityProvider}.
 */
public class AgentTrustJpaEntityProvider implements JpaEntityProvider {

    /** Must match {@link AgentTrustJpaEntityProviderFactory#ID}. */
    static final String FACTORY_ID = "agent-trust-jpa";

    @Override
    public List<Class<?>> getEntities() {
        return List.of(DelegationGrantEntity.class);
    }

    @Override
    public String getChangelogLocation() {
        // Loaded from this jar's classpath; keep in sync with the file in
        // src/main/resources/META-INF/.
        return "META-INF/jpa-changelog-agent-trust.xml";
    }

    @Override
    public String getFactoryId() {
        return FACTORY_ID;
    }

    @Override
    public void close() {
        // no-op
    }
}
