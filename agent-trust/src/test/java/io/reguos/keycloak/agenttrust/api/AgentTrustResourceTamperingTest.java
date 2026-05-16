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
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Negative tests for the v0.2 verifier: every kind of tampering must
 * produce {@code signature_invalid} (or another typed error code, not a
 * silent acceptance). This is the test the spec calls out under
 * "post-signing, the verifier MUST re-check the JWS first" - it's the
 * difference between a signed token and a useful one.
 */
class AgentTrustResourceTamperingTest {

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

        KeycloakContext ctx = mock(KeycloakContext.class);
        when(session.getContext()).thenReturn(ctx);
        when(ctx.getRealm()).thenReturn(realm);
        when(ctx.getUri()).thenThrow(new RuntimeException("no UriInfo in test"));
    }

    @Test
    @DisplayName("body tampering: modified payload fails with signature_invalid")
    void modifyingBodyBreaksSignature() {
        DelegationGrant grant = sampleGrant();
        String token = AgentTrustResource.encodeToken(session, grant, realm);
        String[] parts = token.split("\\.");
        // Replace the payload with a longer JSON that re-asserts the same dlg_id
        // but adds a forged claim. The signature was computed over the original
        // header.payload bytes and so will no longer verify.
        String forgedJson = "{\"dlg_id\":\"" + grant.getId() + "\",\"agt\":\"evil-agent\",\"sub\":\""
                + grant.getPrincipalUserId() + "\",\"iss\":\"agent-trust@test-realm\","
                + "\"aud\":\"reguos-agent-trust\",\"exp\":99999999999,\"iat\":1}";
        String forgedPayload = Base64Url.encode(forgedJson.getBytes(StandardCharsets.UTF_8));
        String tampered = parts[0] + "." + forgedPayload + "." + parts[2];

        AgentTrustResource.VerifyOutcome outcome =
                AgentTrustResource.verifyTokenSignatureAndClaims(session, realm, tampered);

        assertThat(outcome.ok).isFalse();
        assertThat(outcome.errorCode).isEqualTo("signature_invalid");
    }

    @Test
    @DisplayName("signature tampering: flipped signature byte fails with signature_invalid")
    void flippingSignatureByteFailsVerification() {
        DelegationGrant grant = sampleGrant();
        String token = AgentTrustResource.encodeToken(session, grant, realm);

        String[] parts = token.split("\\.");
        byte[] sig = Base64Url.decode(parts[2]);
        // Flip one bit in the middle of the signature.
        sig[sig.length / 2] ^= (byte) 0x01;
        String tampered = parts[0] + "." + parts[1] + "." + Base64Url.encode(sig);

        AgentTrustResource.VerifyOutcome outcome =
                AgentTrustResource.verifyTokenSignatureAndClaims(session, realm, tampered);

        assertThat(outcome.ok).isFalse();
        assertThat(outcome.errorCode).isEqualTo("signature_invalid");
    }

    @Test
    @DisplayName("unknown kid: rejected with kid_unknown")
    void unknownKidIsRejected() {
        DelegationGrant grant = sampleGrant();
        String token = AgentTrustResource.encodeToken(session, grant, realm);

        // Build a header with a kid that the realm doesn't know about, keep the
        // original payload and signature.
        String[] parts = token.split("\\.");
        String forgedHeader = Base64Url.encode(
                "{\"typ\":\"JWT\",\"alg\":\"RS256\",\"kid\":\"unknown-kid\"}"
                        .getBytes(StandardCharsets.UTF_8));
        String tampered = forgedHeader + "." + parts[1] + "." + parts[2];

        AgentTrustResource.VerifyOutcome outcome =
                AgentTrustResource.verifyTokenSignatureAndClaims(session, realm, tampered);

        assertThat(outcome.ok).isFalse();
        assertThat(outcome.errorCode).isEqualTo("kid_unknown");
    }

    private static DelegationGrant sampleGrant() {
        // Use real wall-clock so the verify path's exp check is satisfied
        // before the signature check runs.
        Instant now = Instant.now();
        return new DelegationGrant(
                "33333333-3333-3333-3333-333333333333",
                "user-x",
                "agent-x",
                List.of("email:send"),
                now.plusSeconds(3600),
                now,
                "issuer-x",
                "44444444-4444-4444-4444-444444444444");
    }
}
