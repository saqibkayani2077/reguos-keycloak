/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.models.KeycloakSession;

/**
 * Keycloak {@link SignatureProvider} for ML-DSA. One instance per realm-call;
 * looks up the active signing key from {@code session.keys()} the same way
 * {@code AsymmetricSignatureProvider} does for RSA/EC.
 */
public final class MlDsaSignatureProvider implements SignatureProvider {

    private final KeycloakSession session;
    private final String algorithm;

    public MlDsaSignatureProvider(KeycloakSession session, String algorithm) {
        if (!PqcAlgorithm.isMlDsa(algorithm)) {
            throw new IllegalArgumentException(
                    "MlDsaSignatureProvider does not handle algorithm: " + algorithm);
        }
        this.session = session;
        this.algorithm = algorithm;
    }

    @Override
    public SignatureSignerContext signer() throws SignatureException {
        KeyWrapper key = session.keys().getActiveKey(
                session.getContext().getRealm(), KeyUse.SIG, algorithm);
        if (key == null) {
            throw new SignatureException(
                    "No active ML-DSA signing key found in realm for algorithm " + algorithm);
        }
        SignatureProvider.checkKeyForSignature(key, algorithm, PqcAlgorithm.KEY_TYPE_ML_DSA);
        return new MlDsaSignatureSignerContext(key);
    }

    @Override
    public SignatureSignerContext signer(KeyWrapper key) throws SignatureException {
        SignatureProvider.checkKeyForSignature(key, algorithm, PqcAlgorithm.KEY_TYPE_ML_DSA);
        return new MlDsaSignatureSignerContext(key);
    }

    @Override
    public SignatureVerifierContext verifier(String kid) throws VerificationException {
        KeyWrapper key = session.keys().getKey(
                session.getContext().getRealm(), kid, KeyUse.SIG, algorithm);
        if (key == null) {
            throw new VerificationException(
                    "No ML-DSA verification key for kid=" + kid + " alg=" + algorithm);
        }
        SignatureProvider.checkKeyForVerification(key, algorithm, PqcAlgorithm.KEY_TYPE_ML_DSA);
        return new MlDsaSignatureVerifierContext(key);
    }

    @Override
    public SignatureVerifierContext verifier(KeyWrapper key) throws VerificationException {
        SignatureProvider.checkKeyForVerification(key, algorithm, PqcAlgorithm.KEY_TYPE_ML_DSA);
        return new MlDsaSignatureVerifierContext(key);
    }

    @Override
    public boolean isAsymmetricAlgorithm() {
        return true;
    }

    @Override
    public void close() {
        // no resources to release
    }
}
