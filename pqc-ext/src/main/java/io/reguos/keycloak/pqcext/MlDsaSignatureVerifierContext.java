/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureVerifierContext;

import java.security.PublicKey;
import java.security.Signature;

/**
 * Verifies ML-DSA signatures via BouncyCastle's {@code Signature} service.
 */
public final class MlDsaSignatureVerifierContext implements SignatureVerifierContext {

    private final KeyWrapper key;

    public MlDsaSignatureVerifierContext(KeyWrapper key) throws VerificationException {
        if (key == null) {
            throw new VerificationException("KeyWrapper is null");
        }
        if (key.getPublicKey() == null) {
            throw new VerificationException(
                    "KeyWrapper has no public key for ML-DSA verification (kid="
                            + key.getKid() + ")");
        }
        if (!PqcAlgorithm.isMlDsa(key.getAlgorithm())) {
            throw new VerificationException(
                    "KeyWrapper algorithm '" + key.getAlgorithm() + "' is not ML-DSA");
        }
        this.key = key;
    }

    @Override
    public String getKid() {
        return key.getKid();
    }

    @Override
    public String getAlgorithm() {
        return key.getAlgorithm();
    }

    @Override
    public boolean verify(byte[] data, byte[] signature) throws VerificationException {
        try {
            BouncyCastlePqcProvider.ensureRegistered();
            Signature s = Signature.getInstance(
                    PqcAlgorithm.JCA_ML_DSA, BouncyCastlePqcProvider.providerName());
            s.initVerify((PublicKey) key.getPublicKey());
            s.update(data);
            return s.verify(signature);
        } catch (Exception e) {
            throw new VerificationException(
                    "ML-DSA verification failed for kid " + key.getKid(), e);
        }
    }
}
