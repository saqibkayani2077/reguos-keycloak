/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.crypto.SignatureSignerContext;

import java.security.PrivateKey;
import java.security.Signature;

/**
 * Performs ML-DSA signing using the BouncyCastle {@code Signature} service.
 *
 * <p>ML-DSA includes its own internal hashing (it is a hash-and-sign scheme
 * built on SHAKE-256), so {@link #getHashAlgorithm()} returns {@code null} —
 * Keycloak callers must feed the raw JWS signing input bytes to
 * {@link #sign(byte[])} without a separate digest pass.</p>
 */
public final class MlDsaSignatureSignerContext implements SignatureSignerContext {

    private final KeyWrapper key;

    public MlDsaSignatureSignerContext(KeyWrapper key) {
        if (key == null) {
            throw new IllegalArgumentException("KeyWrapper is null");
        }
        if (key.getPrivateKey() == null) {
            throw new SignatureException("KeyWrapper has no private key for ML-DSA signing");
        }
        if (!PqcAlgorithm.isMlDsa(key.getAlgorithm())) {
            throw new SignatureException(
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
    public String getHashAlgorithm() {
        // ML-DSA is a single-shot signature; no separate hash step at the
        // JWS layer.
        return null;
    }

    @Override
    public byte[] sign(byte[] data) throws SignatureException {
        try {
            BouncyCastlePqcProvider.ensureRegistered();
            Signature signature = Signature.getInstance(
                    PqcAlgorithm.JCA_ML_DSA, BouncyCastlePqcProvider.providerName());
            signature.initSign((PrivateKey) key.getPrivateKey());
            signature.update(data);
            return signature.sign();
        } catch (SignatureException kse) {
            throw kse;
        } catch (Exception e) {
            throw new SignatureException("ML-DSA signing failed for kid " + key.getKid(), e);
        }
    }
}
