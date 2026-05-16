/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Immutable record of a scope-bounded delegation from a human principal to a
 * machine agent. See docs/agent-trust-spec.md for the full token shape and
 * scope grammar.
 *
 * <p>Field semantics:
 * <ul>
 *   <li>{@code id} - opaque server-generated grant identifier (UUID).</li>
 *   <li>{@code principalUserId} - Keycloak user ID of the human on whose
 *       behalf the agent is acting.</li>
 *   <li>{@code agentId} - logical agent identifier (matches the
 *       {@code agent:<id>} username surfaced by AgentIdentityProvider).</li>
 *   <li>{@code scopes} - list of {@code <resource>:<action>} strings
 *       (e.g. "email:send"). See spec for grammar.</li>
 *   <li>{@code expiresAt} - hard expiry; verifyGrant rejects after this.</li>
 *   <li>{@code createdAt} - timestamp the grant was issued.</li>
 *   <li>{@code issuerUserId} - Keycloak user ID of the realm-admin or
 *       service account that issued the grant (may differ from principal).</li>
 *   <li>{@code auditTrailId} - opaque ID linking back to the audit log
 *       entry emitted at issue time.</li>
 * </ul>
 */
public final class DelegationGrant {

    private final String id;
    private final String principalUserId;
    private final String agentId;
    private final List<String> scopes;
    private final Instant expiresAt;
    private final Instant createdAt;
    private final String issuerUserId;
    private final String auditTrailId;

    public DelegationGrant(String id,
                           String principalUserId,
                           String agentId,
                           List<String> scopes,
                           Instant expiresAt,
                           Instant createdAt,
                           String issuerUserId,
                           String auditTrailId) {
        this.id = Objects.requireNonNull(id, "id");
        this.principalUserId = Objects.requireNonNull(principalUserId, "principalUserId");
        this.agentId = Objects.requireNonNull(agentId, "agentId");
        this.scopes = List.copyOf(Objects.requireNonNull(scopes, "scopes"));
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt");
        this.issuerUserId = Objects.requireNonNull(issuerUserId, "issuerUserId");
        this.auditTrailId = Objects.requireNonNull(auditTrailId, "auditTrailId");
    }

    public String getId() { return id; }
    public String getPrincipalUserId() { return principalUserId; }
    public String getAgentId() { return agentId; }
    public List<String> getScopes() { return scopes; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public String getIssuerUserId() { return issuerUserId; }
    public String getAuditTrailId() { return auditTrailId; }

    public boolean isExpired(Instant now) {
        return !now.isBefore(expiresAt);
    }

    /**
     * Returns true iff every requested scope is present in this grant.
     * Scope matching is exact-string for v0.1; v0.2 will introduce the
     * resource/action wildcard grammar described in the spec.
     */
    public boolean coversScopes(List<String> requested) {
        return requested != null && new java.util.HashSet<>(this.scopes).containsAll(requested);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DelegationGrant)) return false;
        DelegationGrant that = (DelegationGrant) o;
        return id.equals(that.id);
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }

    @Override
    public String toString() {
        return "DelegationGrant{" +
                "id='" + id + '\'' +
                ", principalUserId='" + principalUserId + '\'' +
                ", agentId='" + agentId + '\'' +
                ", scopes=" + scopes +
                ", expiresAt=" + expiresAt +
                ", createdAt=" + createdAt +
                ", issuerUserId='" + issuerUserId + '\'' +
                ", auditTrailId='" + auditTrailId + '\'' +
                '}';
    }
}
