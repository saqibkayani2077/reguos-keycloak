/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end ML-DSA sign + verify exercising the same code paths that
 * Keycloak's SignatureProvider would.
 */
class MlDsaSignatureRoundtripTest {

    @BeforeAll
    static void registerProvider() {
        BouncyCastlePqcProvider.ensureRegistered();
    }

    @ParameterizedTest(name = "round-trip {0}")
    @ValueSource(strings = {PqcAlgorithm.ML_DSA_44, PqcAlgorithm.ML_DSA_65, PqcAlgorithm.ML_DSA_87})
    void roundTripSignAndVerifyForEachParameterSet(String algorithm) throws Exception {
        KeyPair pair = MlDsaKeyProvider.generateKeyPair(algorithm);
        KeyWrapper key = MlDsaKeyWrapper.of(
                algorithm, "kid-" + algorithm, pair, KeyStatus.ACTIVE, "test-component", 100L);

        byte[] payload = ("payload-for-" + algorithm).getBytes(StandardCharsets.UTF_8);

        SignatureSignerContext signer = new MlDsaSignatureSignerContext(key);
        byte[] signature = signer.sign(payload);

        SignatureVerifierContext verifier = new MlDsaSignatureVerifierContext(key);
        assertThat(verifier.verify(payload, signature))
                .as("ML-DSA verify must accept its own signature for %s", algorithm)
                .isTrue();
        assertThat(signer.getAlgorithm()).isEqualTo(algorithm);
        assertThat(signer.getHashAlgorithm()).isNull();
        assertThat(verifier.getKid()).isEqualTo("kid-" + algorithm);
        assertThat(signature).isNotEmpty();
    }

    @Test
    @DisplayName("Tampered signature must fail verification")
    void tamperedSignatureFails() throws Exception {
        KeyPair pair = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_65);
        KeyWrapper key = MlDsaKeyWrapper.of(
                PqcAlgorithm.ML_DSA_65, "kid-tamper", pair, KeyStatus.ACTIVE, "test", 0L);

        byte[] payload = "auth payload".getBytes(StandardCharsets.UTF_8);
        byte[] sig = new MlDsaSignatureSignerContext(key).sign(payload);

        // Flip a bit deep inside the signature, well past any header bytes.
        sig[sig.length / 2] ^= (byte) 0x01;

        SignatureVerifierContext verifier = new MlDsaSignatureVerifierContext(key);
        assertThat(verifier.verify(payload, sig))
                .as("Tampered ML-DSA signature must not verify")
                .isFalse();
    }

    @Test
    @DisplayName("Verification with the wrong public key must fail")
    void verificationWithWrongKeyFails() throws Exception {
        KeyPair real = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_44);
        KeyPair other = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_44);

        byte[] payload = "msg".getBytes(StandardCharsets.UTF_8);
        KeyWrapper signing = MlDsaKeyWrapper.of(
                PqcAlgorithm.ML_DSA_44, "kid-real", real, KeyStatus.ACTIVE, "t", 0L);
        KeyWrapper wrongVerify = MlDsaKeyWrapper.of(
                PqcAlgorithm.ML_DSA_44, "kid-other", other, KeyStatus.ACTIVE, "t", 0L);

        byte[] sig = new MlDsaSignatureSignerContext(signing).sign(payload);
        assertThat(new MlDsaSignatureVerifierContext(wrongVerify).verify(payload, sig)).isFalse();
    }

    @Test
    @DisplayName("Constructing a verifier without a public key throws")
    void verifierWithoutPublicKeyThrows() {
        KeyWrapper bare = new KeyWrapper();
        bare.setAlgorithm(PqcAlgorithm.ML_DSA_44);
        bare.setKid("bare");
        assertThatThrownBy(() -> new MlDsaSignatureVerifierContext(bare))
                .isInstanceOf(VerificationException.class);
    }
}
