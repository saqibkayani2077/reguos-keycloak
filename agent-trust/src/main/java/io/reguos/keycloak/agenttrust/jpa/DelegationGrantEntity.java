/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.NamedQueries;
import jakarta.persistence.NamedQuery;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * JPA entity backing {@link io.reguos.keycloak.agenttrust.DelegationGrant}.
 * Registered with Keycloak via
 * {@link AgentTrustJpaEntityProviderFactory} and materialised in the realm
 * database by the Liquibase changelog
 * {@code META-INF/jpa-changelog-agent-trust.xml}.
 *
 * <p>Design notes:
 * <ul>
 *   <li>Scopes are serialised as a JSON array into a single {@code text} column
 *       ({@code scopes_json}) so this maps cleanly to both H2 and PostgreSQL.
 *       Keycloak supports a half-dozen DBs; we MUST NOT rely on the
 *       Postgres-only {@code jsonb} type.</li>
 *   <li>Revocation is a soft-delete: {@code revoked_at} is filled in rather
 *       than the row being deleted. The audit trail requires that grants
 *       remain replayable for at least 7 years (FCA SYSC 9.1, see spec
 *       section 5).</li>
 *   <li>The entity holds primitive types and the timestamps are stored as
 *       {@code TIMESTAMP} (mapped to {@link Instant} via the
 *       {@code DelegationServiceJpa} converter); avoids JPA AttributeConverter
 *       provisioning differences across Keycloak DB profiles.</li>
 * </ul>
 */
@Entity
@Table(
    name = "agent_trust_delegation_grants",
    indexes = {
        @Index(name = "idx_atdg_realm",         columnList = "realm_id"),
        @Index(name = "idx_atdg_principal",     columnList = "principal_user_id"),
        @Index(name = "idx_atdg_agent",         columnList = "agent_id"),
        @Index(name = "idx_atdg_audit_trail",   columnList = "audit_trail_id")
    }
)
@NamedQueries({
    @NamedQuery(
        name = "DelegationGrantEntity.findActiveById",
        query = "SELECT g FROM DelegationGrantEntity g " +
                "WHERE g.id = :id AND g.revokedAt IS NULL"
    ),
    @NamedQuery(
        name = "DelegationGrantEntity.findByIdAnyState",
        query = "SELECT g FROM DelegationGrantEntity g WHERE g.id = :id"
    ),
    @NamedQuery(
        name = "DelegationGrantEntity.listByRealm",
        query = "SELECT g FROM DelegationGrantEntity g " +
                "WHERE g.realmId = :realmId ORDER BY g.createdAt DESC"
    )
})
public class DelegationGrantEntity {

    @Id
    @Column(name = "id", length = 36, nullable = false)
    private String id;

    @Column(name = "realm_id", length = 36, nullable = false)
    private String realmId;

    @Column(name = "principal_user_id", length = 36, nullable = false)
    private String principalUserId;

    @Column(name = "agent_id", length = 255, nullable = false)
    private String agentId;

    /** JSON array of scope strings; (de)serialised in DelegationServiceJpa. */
    @Column(name = "scopes_json", columnDefinition = "TEXT", nullable = false)
    private String scopesJson;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "issuer_user_id", length = 36, nullable = false)
    private String issuerUserId;

    @Column(name = "audit_trail_id", length = 36, nullable = false)
    private String auditTrailId;

    /** Soft-delete: NULL while active, set on revoke. */
    @Column(name = "revoked_at")
    private Instant revokedAt;

    public DelegationGrantEntity() {
        // JPA
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }

    public String getPrincipalUserId() { return principalUserId; }
    public void setPrincipalUserId(String principalUserId) { this.principalUserId = principalUserId; }

    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }

    public String getScopesJson() { return scopesJson; }
    public void setScopesJson(String scopesJson) { this.scopesJson = scopesJson; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public String getIssuerUserId() { return issuerUserId; }
    public void setIssuerUserId(String issuerUserId) { this.issuerUserId = issuerUserId; }

    public String getAuditTrailId() { return auditTrailId; }
    public void setAuditTrailId(String auditTrailId) { this.auditTrailId = auditTrailId; }

    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
}
