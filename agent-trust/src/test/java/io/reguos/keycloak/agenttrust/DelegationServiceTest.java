/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Unit tests for {@link DelegationService} against the v0.2 JPA-backed
 * store. Cover the three lifecycle paths the JAX-RS resource exposes:
 * issue+verify happy path, expired-grant rejection, scope-mismatch
 * rejection, soft-delete revocation, and argument validation. Tests
 * run against an in-memory H2 EntityManager (see {@link TestJpa}); the
 * production runtime swaps that for Keycloak's realm datasource without
 * code change.
 */
class DelegationServiceTest {

    private static final String REALM_ID = "test-realm";

    private MutableClock clock;
    private InMemoryAuditSink sink;
    private TestJpa jpa;
    private DelegationService service;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-05-15T10:00:00Z"));
        sink = new InMemoryAuditSink();
        jpa = new TestJpa();
        service = new DelegationService(clock, sink, jpa::txEm, () -> REALM_ID);
    }

    @AfterEach
    void tearDown() {
        if (jpa != null) {
            jpa.commitIfActive();
            jpa.close();
        }
    }

    @Test
    @DisplayName("issueGrant + verifyGrant returns the grant when scopes match and not expired")
    void happyPathIssueAndVerify() {
        DelegationGrant grant = service.issueGrant(
                "user-123",
                "agent-mailer-001",
                List.of("email:send", "calendar:read"),
                clock.instant().plus(Duration.ofHours(1)),
                "admin-1");

        assertThat(grant.getId()).isNotBlank();
        assertThat(grant.getAuditTrailId()).isNotBlank();

        Optional<DelegationGrant> verified =
                service.verifyGrant(grant.getId(), List.of("email:send"));

        assertThat(verified).isPresent();
        assertThat(verified.get().getAgentId()).isEqualTo("agent-mailer-001");
        assertThat(verified.get().getScopes())
                .containsExactlyInAnyOrder("email:send", "calendar:read");
        assertThat(sink.events()).extracting(AuditEvent::getType)
                .containsExactly(AuditEvent.Type.ISSUE, AuditEvent.Type.VERIFY_OK);
    }

    @Test
    @DisplayName("verifyGrant returns empty when expiresAt has passed")
    void expiredGrantIsRejected() {
        DelegationGrant grant = service.issueGrant(
                "user-123",
                "agent-mailer-001",
                List.of("email:send"),
                clock.instant().plus(Duration.ofMinutes(5)),
                "admin-1");

        // Move past the expiry.
        clock.advance(Duration.ofMinutes(10));

        Optional<DelegationGrant> verified =
                service.verifyGrant(grant.getId(), List.of("email:send"));

        assertThat(verified).isEmpty();
        assertThat(sink.events()).extracting(AuditEvent::getType)
                .containsExactly(AuditEvent.Type.ISSUE, AuditEvent.Type.VERIFY_DENY);
    }

    @Test
    @DisplayName("verifyGrant returns empty when requested scope is not in the grant")
    void scopeMismatchIsRejected() {
        DelegationGrant grant = service.issueGrant(
                "user-123",
                "agent-mailer-001",
                List.of("email:send"),
                clock.instant().plus(Duration.ofHours(1)),
                "admin-1");

        Optional<DelegationGrant> verified =
                service.verifyGrant(grant.getId(), List.of("calendar:write"));

        assertThat(verified).isEmpty();
        assertThat(sink.events()).extracting(AuditEvent::getType)
                .containsExactly(AuditEvent.Type.ISSUE, AuditEvent.Type.VERIFY_DENY);
    }

    @Test
    @DisplayName("revokeGrant soft-deletes the row and subsequent verify fails")
    void revokeRemovesGrant() {
        DelegationGrant grant = service.issueGrant(
                "user-123",
                "agent-mailer-001",
                List.of("email:send"),
                clock.instant().plus(Duration.ofHours(1)),
                "admin-1");

        boolean removed = service.revokeGrant(grant.getId(), "admin-1");
        assertThat(removed).isTrue();

        Optional<DelegationGrant> verified =
                service.verifyGrant(grant.getId(), List.of("email:send"));
        assertThat(verified).isEmpty();

        // size() counts ALL rows including soft-deleted: revoke must NOT
        // physically delete the audit row.
        assertThat(service.size()).isEqualTo(1);

        assertThat(sink.events()).extracting(AuditEvent::getType)
                .containsExactly(AuditEvent.Type.ISSUE, AuditEvent.Type.REVOKE,
                        AuditEvent.Type.VERIFY_DENY);
    }

    @Test
    @DisplayName("issueGrant rejects empty scopes and past expiry")
    void invalidIssueArgumentsRejected() {
        assertThatThrownBy(() -> service.issueGrant(
                "user-123", "agent-1", List.of(),
                clock.instant().plus(Duration.ofHours(1)), "admin-1"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> service.issueGrant(
                "user-123", "agent-1", List.of("email:send"),
                clock.instant().minus(Duration.ofMinutes(1)), "admin-1"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** Hand-rolled mutable clock so we can test expiry without Mockito. */
    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant start) { this.now = start; }
        void advance(Duration d) { this.now = this.now.plus(d); }

        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId z) { return this; }
        @Override public Instant instant() { return now; }
    }
}
