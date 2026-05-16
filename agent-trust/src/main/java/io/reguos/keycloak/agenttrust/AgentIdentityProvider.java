/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStorageProvider;
import org.keycloak.storage.adapter.AbstractInMemoryUserAdapter;
import org.keycloak.storage.user.UserLookupProvider;

import java.util.List;
import java.util.stream.Stream;

/**
 * Read-only {@link UserStorageProvider} that materialises usernames of the
 * form {@code agent:<agent-id>} as Keycloak users with a single attribute
 * {@code agent_id}. These synthetic users are the canonical identity of the
 * machine actor and the {@code subject} of any access token issued.
 *
 * <p>v0.1 limitations:
 * <ul>
 *   <li>No persistence: agents are recognised on-demand by username pattern;
 *       there is no agent registry. v0.2 will introduce a JPA-backed
 *       {@code AgentEntity}.</li>
 *   <li>No credentials: agents authenticate via delegation tokens
 *       (see {@link DelegationService}), not passwords. The
 *       {@link SubjectCredentialManager} returned by the adapter rejects all
 *       credential operations.</li>
 *   <li>No write APIs: registration is out of scope for v0.1.</li>
 * </ul>
 */
public class AgentIdentityProvider implements UserStorageProvider, UserLookupProvider {

    public static final String USERNAME_PREFIX = "agent:";
    public static final String ATTR_AGENT_ID = "agent_id";

    private final KeycloakSession session;
    private final ComponentModel model;

    public AgentIdentityProvider(KeycloakSession session, ComponentModel model) {
        this.session = session;
        this.model = model;
    }

    @Override
    public void close() {
        // no resources to release in v0.1
    }

    @Override
    public UserModel getUserById(RealmModel realm, String id) {
        StorageId storageId = new StorageId(id);
        return getUserByUsername(realm, storageId.getExternalId());
    }

    @Override
    public UserModel getUserByUsername(RealmModel realm, String username) {
        if (username == null || !username.startsWith(USERNAME_PREFIX)) {
            return null;
        }
        String agentId = username.substring(USERNAME_PREFIX.length());
        if (agentId.isEmpty()) {
            return null;
        }
        SyntheticAgentUser user = new SyntheticAgentUser(session, realm, model, agentId);
        user.setReadonly(true);
        return user;
    }

    @Override
    public UserModel getUserByEmail(RealmModel realm, String email) {
        // Agents do not have email addresses.
        return null;
    }

    /**
     * Read-only adapter that surfaces an agent as a Keycloak {@link UserModel}.
     * Inherits all attribute / role / group plumbing from
     * {@link AbstractInMemoryUserAdapter}; we only contribute the username,
     * the {@code agent_id} attribute, and a no-op credential manager.
     */
    static final class SyntheticAgentUser extends AbstractInMemoryUserAdapter {

        private final String agentId;

        SyntheticAgentUser(KeycloakSession session, RealmModel realm,
                           ComponentModel storage, String agentId) {
            super(session, realm,
                    new StorageId(storage.getId(), USERNAME_PREFIX + agentId).getId());
            this.agentId = agentId;
            setUsername(USERNAME_PREFIX + agentId);
            setSingleAttribute(ATTR_AGENT_ID, agentId);
        }

        @Override
        public SubjectCredentialManager credentialManager() {
            return NoOpCredentialManager.INSTANCE;
        }

        public String getAgentId() {
            return agentId;
        }
    }

    /**
     * Credential manager that rejects every credential operation. Agents
     * do not authenticate with stored credentials; they present delegation
     * tokens validated by {@link DelegationService}.
     */
    static final class NoOpCredentialManager implements SubjectCredentialManager {
        static final NoOpCredentialManager INSTANCE = new NoOpCredentialManager();

        @Override public boolean isValid(List<CredentialInput> inputs) { return false; }
        @Override public boolean updateCredential(CredentialInput input) { return false; }
        @Override public void updateStoredCredential(CredentialModel cred) { /* no-op */ }
        @Override public CredentialModel createStoredCredential(CredentialModel cred) { return null; }
        @Override public boolean removeStoredCredentialById(String id) { return false; }
        @Override public CredentialModel getStoredCredentialById(String id) { return null; }
        @Override public Stream<CredentialModel> getStoredCredentialsStream() { return Stream.empty(); }
        @Override public Stream<CredentialModel> getStoredCredentialsByTypeStream(String type) { return Stream.empty(); }
        @Override public CredentialModel getStoredCredentialByNameAndType(String name, String type) { return null; }
        @Override public boolean moveStoredCredentialTo(String id, String newPreviousCredentialId) { return false; }
        @Override public void updateCredentialLabel(String credentialId, String userLabel) { /* no-op */ }
        @Override public void disableCredentialType(String credentialType) { /* no-op */ }
        @Override public Stream<String> getDisableableCredentialTypesStream() { return Stream.empty(); }
        @Override public boolean isConfiguredFor(String type) { return false; }
        @Override public boolean isConfiguredLocally(String type) { return false; }
        @Override public Stream<String> getConfiguredUserStorageCredentialTypesStream() { return Stream.empty(); }
        @Override public CredentialModel createCredentialThroughProvider(CredentialModel model) { return null; }
    }
}
