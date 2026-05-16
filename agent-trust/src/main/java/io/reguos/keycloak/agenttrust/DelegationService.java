/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.reguos.keycloak.agenttrust.jpa.DelegationGrantEntity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Issue, verify and revoke {@link DelegationGrant}s.
 *
 * <p>v0.2 persistence: each operation hits the realm's JPA datasource via
 * {@code session.getProvider(JpaConnectionProvider.class).getEntityManager()}.
 * Scopes are serialised to JSON in the {@code scopes_json} TEXT column so
 * the schema is portable across every DB Keycloak supports. Revocation is
 * a soft-delete: the row's {@code revoked_at} timestamp is filled in
 * rather than the row being removed, preserving audit replayability
 * (FCA SYSC 9.1 / DTAC require 7-25 year retention).
 *
 * <p>The service does not enforce realm scoping at the storage layer alone;
 * callers MUST construct it with a session whose context's realm is the
 * one they are authorising against. The JAX-RS resource layer (see
 * {@link io.reguos.keycloak.agenttrust.api.AgentTrustResource}) handles
 * that automatically.
 */
public class DelegationService {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<List<String>> SCOPE_LIST_TYPE =
            new TypeReference<List<String>>() {};

    private final Clock clock;
    private final AuditSink auditSink;
    /** Supplies the EntityManager bound to the calling realm's datasource. */
    private final Supplier<EntityManager> entityManagerSupplier;
    /** Supplies the realm id for the realm scoping every write. */
    private final Supplier<String> realmIdSupplier;

    /**
     * Production constructor: pulls the EntityManager from Keycloak's JPA
     * provider and the realm id from the session context.
     */
    public DelegationService(KeycloakSession session, Clock clock, AuditSink auditSink) {
        this(
            clock,
            auditSink,
            () -> Objects.requireNonNull(
                    session.getProvider(JpaConnectionProvider.class),
                    "JpaConnectionProvider not available on this session")
                .getEntityManager(),
            () -> Objects.requireNonNull(
                    session.getContext().getRealm(),
                    "no realm bound to the session context")
                .getId()
        );
        Objects.requireNonNull(session, "session");
    }

    /**
     * Test/extension constructor. Bring your own EntityManager + realm id
     * supplier so unit tests can run against an H2 in-memory EM without
     * standing up a full Keycloak session.
     */
    public DelegationService(Clock clock,
                             AuditSink auditSink,
                             Supplier<EntityManager> entityManagerSupplier,
                             Supplier<String> realmIdSupplier) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.auditSink = Objects.requireNonNull(auditSink, "auditSink");
        this.entityManagerSupplier = Objects.requireNonNull(entityManagerSupplier, "entityManagerSupplier");
        this.realmIdSupplier = Objects.requireNonNull(realmIdSupplier, "realmIdSupplier");
    }

    /**
     * Issue a grant. Caller is responsible for authorising the issuer (the
     * JAX-RS resource enforces realm-admin auth before calling this).
     *
     * @throws IllegalArgumentException if scopes is empty or expiresAt is
     *         not strictly in the future.
     */
    public DelegationGrant issueGrant(String principalUserId,
                                      String agentId,
                                      List<String> scopes,
                                      Instant expiresAt,
                                      String issuerUserId) {
        Objects.requireNonNull(principalUserId, "principalUserId");
        Objects.requireNonNull(agentId, "agentId");
        Objects.requireNonNull(scopes, "scopes");
        Objects.requireNonNull(expiresAt, "expiresAt");
        Objects.requireNonNull(issuerUserId, "issuerUserId");
        if (scopes.isEmpty()) {
            throw new IllegalArgumentException("scopes must not be empty");
        }
        Instant now = clock.instant();
        if (!expiresAt.isAfter(now)) {
            throw new IllegalArgumentException("expiresAt must be in the future");
        }

        String id = UUID.randomUUID().toString();
        String auditTrailId = UUID.randomUUID().toString();
        List<String> frozenScopes = List.copyOf(scopes);

        DelegationGrantEntity entity = new DelegationGrantEntity();
        entity.setId(id);
        entity.setRealmId(realmIdSupplier.get());
        entity.setPrincipalUserId(principalUserId);
        entity.setAgentId(agentId);
        entity.setScopesJson(serialiseScopes(frozenScopes));
        entity.setExpiresAt(expiresAt);
        entity.setCreatedAt(now);
        entity.setIssuerUserId(issuerUserId);
        entity.setAuditTrailId(auditTrailId);
        entity.setRevokedAt(null);

        EntityManager em = entityManagerSupplier.get();
        em.persist(entity);
        em.flush();

        DelegationGrant grant = new DelegationGrant(
                id, principalUserId, agentId, frozenScopes,
                expiresAt, now, issuerUserId, auditTrailId);
        auditSink.record(new AuditEvent(
                AuditEvent.Type.ISSUE, auditTrailId, id, agentId, principalUserId,
                issuerUserId, frozenScopes, now));
        return grant;
    }

    /**
     * Look up grant by id and verify it covers {@code requestedScopes}, is
     * not expired, and is not revoked. Emits a VERIFY audit event regardless
     * of outcome.
     */
    public Optional<DelegationGrant> verifyGrant(String grantId, List<String> requestedScopes) {
        Objects.requireNonNull(grantId, "grantId");
        Objects.requireNonNull(requestedScopes, "requestedScopes");
        Instant now = clock.instant();

        Optional<DelegationGrantEntity> active = findActiveEntity(grantId);
        Optional<DelegationGrant> domain = active.map(this::toDomain);
        boolean ok = domain.isPresent()
                && !domain.get().isExpired(now)
                && domain.get().coversScopes(requestedScopes);

        auditSink.record(new AuditEvent(
                ok ? AuditEvent.Type.VERIFY_OK : AuditEvent.Type.VERIFY_DENY,
                UUID.randomUUID().toString(),
                grantId,
                domain.map(DelegationGrant::getAgentId).orElse(null),
                domain.map(DelegationGrant::getPrincipalUserId).orElse(null),
                null,
                requestedScopes,
                now));
        return ok ? domain : Optional.empty();
    }

    /**
     * Revoke an issued grant via soft-delete (sets {@code revoked_at}).
     * Returns true if an active grant was found and revoked.
     */
    public boolean revokeGrant(String grantId, String revokerUserId) {
        Objects.requireNonNull(grantId, "grantId");
        Objects.requireNonNull(revokerUserId, "revokerUserId");

        EntityManager em = entityManagerSupplier.get();
        DelegationGrantEntity entity = em.find(DelegationGrantEntity.class, grantId);
        if (entity == null || entity.getRevokedAt() != null) {
            return false;
        }
        Instant now = clock.instant();
        entity.setRevokedAt(now);
        em.merge(entity);
        em.flush();

        auditSink.record(new AuditEvent(
                AuditEvent.Type.REVOKE,
                UUID.randomUUID().toString(),
                grantId,
                entity.getAgentId(),
                entity.getPrincipalUserId(),
                revokerUserId,
                deserialiseScopes(entity.getScopesJson()),
                now));
        return true;
    }

    public Optional<DelegationGrant> findGrant(String grantId) {
        return findActiveEntity(grantId).map(this::toDomain);
    }

    /**
     * List every grant (active and revoked) for the current realm. Intended
     * for admin tooling, not the hot path. Returns oldest-first wrt the
     * named query's ORDER BY clause.
     */
    public List<DelegationGrant> listGrantsForRealm() {
        EntityManager em = entityManagerSupplier.get();
        return em.createNamedQuery("DelegationGrantEntity.listByRealm", DelegationGrantEntity.class)
                .setParameter("realmId", realmIdSupplier.get())
                .getResultList()
                .stream()
                .map(this::toDomain)
                .toList();
    }

    /** Test/inspection hook. Counts ALL grants for the bound realm. */
    public int size() {
        EntityManager em = entityManagerSupplier.get();
        Number n = (Number) em.createQuery(
                "SELECT COUNT(g) FROM DelegationGrantEntity g WHERE g.realmId = :realmId")
                .setParameter("realmId", realmIdSupplier.get())
                .getSingleResult();
        return n.intValue();
    }

    // --- helpers ----------------------------------------------------------

    private Optional<DelegationGrantEntity> findActiveEntity(String grantId) {
        try {
            EntityManager em = entityManagerSupplier.get();
            DelegationGrantEntity e = em
                    .createNamedQuery("DelegationGrantEntity.findActiveById", DelegationGrantEntity.class)
                    .setParameter("id", grantId)
                    .getSingleResult();
            return Optional.of(e);
        } catch (NoResultException ignored) {
            return Optional.empty();
        }
    }

    private DelegationGrant toDomain(DelegationGrantEntity e) {
        return new DelegationGrant(
                e.getId(),
                e.getPrincipalUserId(),
                e.getAgentId(),
                deserialiseScopes(e.getScopesJson()),
                e.getExpiresAt(),
                e.getCreatedAt(),
                e.getIssuerUserId(),
                e.getAuditTrailId());
    }

    private static String serialiseScopes(List<String> scopes) {
        try {
            return MAPPER.writeValueAsString(scopes);
        } catch (Exception ex) {
            throw new RuntimeException("scopes serialisation failed", ex);
        }
    }

    private static List<String> deserialiseScopes(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return MAPPER.readValue(json, SCOPE_LIST_TYPE);
        } catch (Exception ex) {
            // Tolerant: a corrupt row should not crash the verify path.
            return new ArrayList<>();
        }
    }
}
