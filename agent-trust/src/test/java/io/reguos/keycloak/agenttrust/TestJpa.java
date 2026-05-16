/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.EntityTransaction;
import jakarta.persistence.Persistence;

/**
 * Test fixture that boots an H2-backed EntityManager for the
 * agent-trust-test persistence unit. The DelegationService is happy with
 * any javax/jakarta-EM, so we don't need a full Keycloak session for the
 * persistence-layer tests.
 *
 * <p>Wraps each unit-test operation in a transaction-per-call to match the
 * default Keycloak JPA behaviour (the realm's JpaConnectionProvider hands
 * out one EM per session and the session lifecycle commits at the end).
 */
final class TestJpa implements AutoCloseable {

    private final EntityManagerFactory emf;
    private final EntityManager em;

    TestJpa() {
        this.emf = Persistence.createEntityManagerFactory("agent-trust-test");
        this.em = emf.createEntityManager();
    }

    EntityManager em() {
        return em;
    }

    /**
     * Returns an EntityManager wrapper that auto-begins a transaction on
     * each call and immediately commits on flush. Cheap and good enough for
     * the test surface.
     */
    EntityManager txEm() {
        // For our tests we open a long-lived transaction so calls within a
        // single test see each other's writes without us having to begin/commit
        // around every persist. The DelegationService calls em.flush() itself.
        EntityTransaction tx = em.getTransaction();
        if (!tx.isActive()) {
            tx.begin();
        }
        return em;
    }

    void commitIfActive() {
        EntityTransaction tx = em.getTransaction();
        if (tx.isActive()) {
            tx.commit();
        }
    }

    @Override
    public void close() {
        try {
            EntityTransaction tx = em.getTransaction();
            if (tx.isActive()) {
                tx.rollback();
            }
        } finally {
            em.close();
            emf.close();
        }
    }
}
