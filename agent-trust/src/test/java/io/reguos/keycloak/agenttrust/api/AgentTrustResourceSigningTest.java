/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.api;

import io.reguos.keycloak.agenttrust.DelegationGrant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.Base64Url;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Round-trip test for the v0.2 RS256 token shape. Builds an RSA key pair,
 * wires a mock {@link KeyManager} that returns it for the realm's active
 * signing key, asks {@link AgentTrustResource#encodeToken} to produce a
 * token, and confirms that
 *
 * <ul>
 *   <li>the header is {@code {alg:RS256, kid:<our key id>, typ:JWT}},</li>
 *   <li>the body carries the agent-trust claims plus {@code iss}, {@code sub},
 *       {@code aud}, {@code iat}, {@code exp},</li>
 *   <li>{@code AgentTrustResource.verifyTokenSignatureAndClaims} returns
 *       a successful outcome carrying the same {@code dlg_id}.</li>
 * </ul>
 */
class AgentTrustResourceSigningTest {

    private KeyWrapper key;
    private KeycloakSession session;
    private RealmModel realm;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        key = new KeyWrapper();
        key.setKid("test-rs256-kid");
        key.setAlgorithm(Algorithm.RS256);
        key.setType(KeyType.RSA);
        key.setUse(KeyUse.SIG);
        key.setStatus(KeyStatus.ACTIVE);
        key.setPrivateKey(kp.getPrivate());
        key.setPublicKey(kp.getPublic());

        session = mock(KeycloakSession.class);
        realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn("test-realm");

        KeyManager km = mock(KeyManager.class);
        when(session.keys()).thenReturn(km);
        when(km.getActiveKey(eq(realm), eq(KeyUse.SIG), eq(Algorithm.RS256))).thenReturn(key);
        when(km.getKey(eq(realm), eq(key.getKid()), eq(KeyUse.SIG), eq(Algorithm.RS256))).thenReturn(key);

        // Context with no UriInfo so resolveIssuer falls back to the stable string.
        KeycloakContext ctx = mock(KeycloakContext.class);
        when(session.getContext()).thenReturn(ctx);
        when(ctx.getRealm()).thenReturn(realm);
        when(ctx.getUri()).thenThrow(new RuntimeException("no UriInfo in test"));
    }

    @Test
    @DisplayName("encodeToken produces an RS256 JWS with the realm's kid")
    void encodedTokenHeaderIsRs256WithKid() throws Exception {
        DelegationGrant grant = sampleGrant();

        String token = AgentTrustResource.encodeToken(session, grant, realm);

        // Three segments: header.payload.signature
        String[] parts = token.split("\\.");
        assertThat(parts).hasSize(3);
        assertThat(parts[2]).as("signature segment must not be empty (alg:none rejected)").isNotBlank();

        JWSInput jws = new JWSInput(token);
        assertThat(jws.getHeader().getRawAlgorithm()).isEqualTo("RS256");
        assertThat(jws.getHeader().getKeyId()).isEqualTo("test-rs256-kid");
        assertThat(jws.getHeader().getType()).isEqualTo("JWT");
    }

    @Test
    @DisplayName("encoded token body carries iss, sub, aud, exp, iat plus delegation claims")
    void encodedTokenBodyShape() throws Exception {
        DelegationGrant grant = sampleGrant();
        String token = AgentTrustResource.encodeToken(session, grant, realm);

        JWSInput jws = new JWSInput(token);
        @SuppressWarnings("unchecked")
        Map<String, Object> claims = jws.readJsonContent(Map.class);

        assertThat(claims).containsEntry("iss", "agent-trust@test-realm");
        assertThat(claims).containsEntry("sub", grant.getPrincipalUserId());
        assertThat(claims).containsEntry("aud", "reguos-agent-trust");
        assertThat(claims).containsEntry("agt", grant.getAgentId());
        assertThat(claims).containsEntry("dlg_id", grant.getId());
        assertThat(claims).containsKey("iat");
        assertThat(claims).containsKey("exp");
        assertThat(claims).containsKey("dlg_exp");
        assertThat(claims).containsKey("dlg_scopes");
    }

    @Test
    @DisplayName("verifyTokenSignatureAndClaims accepts a freshly-issued token")
    void verifyRoundTrips() {
        DelegationGrant grant = sampleGrant();
        String token = AgentTrustResource.encodeToken(session, grant, realm);

        AgentTrustResource.VerifyOutcome outcome =
                AgentTrustResource.verifyTokenSignatureAndClaims(session, realm, token);

        assertThat(outcome.ok).isTrue();
        assertThat(outcome.grantId).isEqualTo(grant.getId());
    }

    @Test
    @DisplayName("verifyTokenSignatureAndClaims rejects alg:none tokens")
    void rejectsAlgNoneToken() {
        // Hand-craft an alg:none token to make sure the v0.1 shape is rejected.
        String header = Base64Url.encode("{\"typ\":\"JWT\",\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64Url.encode("{\"dlg_id\":\"abc\"}".getBytes(StandardCharsets.UTF_8));
        String token = header + "." + payload + ".";

        AgentTrustResource.VerifyOutcome outcome =
                AgentTrustResource.verifyTokenSignatureAndClaims(session, realm, token);

        assertThat(outcome.ok).isFalse();
        assertThat(outcome.errorCode).isEqualTo("alg_not_allowed");
    }

    // --- helpers ----------------------------------------------------------

    private static DelegationGrant sampleGrant() {
        // Use real wall-clock so the verify path's exp check is satisfied.
        Instant now = Instant.now();
        return new DelegationGrant(
                "11111111-1111-1111-1111-111111111111",
                "user-x",
                "agent-x",
                List.of("email:send", "calendar:read"),
                now.plusSeconds(3600),
                now,
                "issuer-x",
                "22222222-2222-2222-2222-222222222222");
    }
}
