/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;

import java.security.KeyPair;

/**
 * Thin {@link KeyWrapper} factory specialised for ML-DSA key pairs.
 *
 * <p>Keycloak's {@code KeyWrapper} is non-final and has the public setters we
 * need (algorithm, kid, type, use, status, public/private key), so we expose a
 * single static factory rather than subclassing. Subclassing {@code KeyWrapper}
 * is intentionally avoided because Keycloak clones it via {@link
 * KeyWrapper#cloneKey()} which only copies the base type's fields.</p>
 */
public final class MlDsaKeyWrapper {

    private MlDsaKeyWrapper() {
    }

    /**
     * Build a Keycloak {@link KeyWrapper} for an ML-DSA key pair.
     *
     * @param algorithm   one of {@link PqcAlgorithm#ML_DSA_44}/{@code _65}/{@code _87}
     * @param kid         JWK key id
     * @param keyPair     BouncyCastle-generated ML-DSA key pair
     * @param status      ACTIVE / PASSIVE / DISABLED
     * @param providerId  Keycloak provider component id (so the realm key UI
     *                    can attribute the key to a provider row)
     * @param priority    Keycloak provider priority (higher wins for signing)
     */
    public static KeyWrapper of(String algorithm,
                                String kid,
                                KeyPair keyPair,
                                KeyStatus status,
                                String providerId,
                                long priority) {
        if (!PqcAlgorithm.isMlDsa(algorithm)) {
            throw new IllegalArgumentException("Unsupported ML-DSA algorithm: " + algorithm);
        }
        KeyWrapper key = new KeyWrapper();
        key.setProviderId(providerId);
        key.setProviderPriority(priority);
        key.setKid(kid);
        key.setAlgorithm(algorithm);
        key.setType(PqcAlgorithm.KEY_TYPE_ML_DSA);
        key.setUse(KeyUse.SIG);
        key.setStatus(status);
        key.setPublicKey(keyPair.getPublic());
        key.setPrivateKey(keyPair.getPrivate());
        return key;
    }
}
