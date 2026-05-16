/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.storage.UserStorageProviderFactory;

/**
 * SPI factory for {@link AgentIdentityProvider}. Registered via
 * {@code META-INF/services/org.keycloak.storage.UserStorageProviderFactory}.
 *
 * <p>To enable in a realm: Admin Console -> User Federation -> Add Provider
 * -> "agent-identity" (id below).
 */
public class AgentIdentityProviderFactory implements UserStorageProviderFactory<AgentIdentityProvider> {

    public static final String PROVIDER_ID = "agent-identity";

    @Override
    public AgentIdentityProvider create(KeycloakSession session, ComponentModel model) {
        return new AgentIdentityProvider(session, model);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "ReguOS agent identity layer. Resolves usernames of the form "
                + "agent:<agent-id> to read-only Keycloak users; agents "
                + "authenticate via delegation tokens issued by the "
                + "agent-trust JAX-RS resource.";
    }
}
