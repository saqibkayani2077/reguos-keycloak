/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import io.reguos.keycloak.agenttrust.jpa.DelegationGrantEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Round-trip tests that pin down JPA-specific behaviour we care about:
 *
 * <ul>
 *   <li>Rows actually land in {@code agent_trust_delegation_grants}.</li>
 *   <li>{@code scopes_json} is a JSON string, not a Postgres-only blob.</li>
 *   <li>Revocation is a soft-delete: {@code revoked_at} is filled in, the
 *       row remains.</li>
 *   <li>{@code listGrantsForRealm} is scoped by realm id.</li>
 * </ul>
 */
class DelegationServiceJpaTest {

    private TestJpa jpa;
    private InMemoryAuditSink sink;
    private DelegationService service;
    private MutableClock clock;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-05-15T10:00:00Z"));
        sink = new InMemoryAuditSink();
        jpa = new TestJpa();
        service = new DelegationService(clock, sink, jpa::txEm, () -> "realm-a");
    }

    @AfterEach
    void tearDown() {
        if (jpa != null) {
            jpa.commitIfActive();
            jpa.close();
        }
    }

    @Test
    @DisplayName("issued grant is persisted as a row with JSON-encoded scopes")
    void issuedGrantPersistsRow() {
        DelegationGrant grant = service.issueGrant(
                "user-x",
                "agent-x",
                List.of("email:send", "documents:read"),
                clock.instant().plus(Duration.ofHours(1)),
                "issuer-x");

        DelegationGrantEntity row = jpa.em().find(DelegationGrantEntity.class, grant.getId());
        assertThat(row).isNotNull();
        assertThat(row.getRealmId()).isEqualTo("realm-a");
        assertThat(row.getAgentId()).isEqualTo("agent-x");
        assertThat(row.getPrincipalUserId()).isEqualTo("user-x");
        assertThat(row.getRevokedAt()).isNull();
        // JSON-encoded; portable across DBs (vs Postgres jsonb).
        assertThat(row.getScopesJson()).startsWith("[").endsWith("]");
        assertThat(row.getScopesJson()).contains("\"email:send\"");
        assertThat(row.getScopesJson()).contains("\"documents:read\"");
    }

    @Test
    @DisplayName("revokeGrant fills revoked_at; the row is NOT physically deleted")
    void revokeSoftDeletes() {
        DelegationGrant grant = service.issueGrant(
                "user-x",
                "agent-x",
                List.of("email:send"),
                clock.instant().plus(Duration.ofHours(1)),
                "issuer-x");

        boolean removed = service.revokeGrant(grant.getId(), "admin-x");
        assertThat(removed).isTrue();

        DelegationGrantEntity row = jpa.em().find(DelegationGrantEntity.class, grant.getId());
        assertThat(row).isNotNull();
        assertThat(row.getRevokedAt()).isNotNull();

        // Second revoke is a no-op.
        boolean revokedAgain = service.revokeGrant(grant.getId(), "admin-x");
        assertThat(revokedAgain).isFalse();
    }

    @Test
    @DisplayName("listGrantsForRealm filters by the bound realm id")
    void listForRealmIsScoped() {
        // First DelegationService is bound to realm-a (set in setUp).
        service.issueGrant("u1", "a1", List.of("email:send"),
                clock.instant().plus(Duration.ofHours(1)), "i1");
        service.issueGrant("u2", "a2", List.of("email:read"),
                clock.instant().plus(Duration.ofHours(1)), "i1");

        // A second service bound to realm-b sharing the same EntityManager.
        DelegationService realmBService =
                new DelegationService(clock, sink, jpa::txEm, () -> "realm-b");
        realmBService.issueGrant("u3", "a3", List.of("calendar:read"),
                clock.instant().plus(Duration.ofHours(1)), "i2");

        assertThat(service.listGrantsForRealm()).hasSize(2);
        assertThat(realmBService.listGrantsForRealm()).hasSize(1);
        assertThat(realmBService.listGrantsForRealm().get(0).getAgentId()).isEqualTo("a3");
    }

    static final class MutableClock extends Clock {
        private Instant now;
        MutableClock(Instant start) { this.now = start; }
        void advance(Duration d) { this.now = this.now.plus(d); }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId z) { return this; }
        @Override public Instant instant() { return now; }
    }
}
