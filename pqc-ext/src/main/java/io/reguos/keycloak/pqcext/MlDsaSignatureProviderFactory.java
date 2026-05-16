/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.Config;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * One Keycloak {@link SignatureProviderFactory} per ML-DSA parameter set.
 *
 * <p>Keycloak resolves a {@code SignatureProvider} for an algorithm string by
 * looking up the factory whose {@link #getId()} equals that algorithm — so we
 * register three concrete subclasses (44/65/87), each with its parameter set
 * baked in. This matches how Keycloak ships separate factories for RS256 /
 * RS384 / RS512.</p>
 */
public abstract class MlDsaSignatureProviderFactory implements SignatureProviderFactory {

    private final String algorithm;

    protected MlDsaSignatureProviderFactory(String algorithm) {
        if (!PqcAlgorithm.isMlDsa(algorithm)) {
            throw new IllegalArgumentException(
                    "Unsupported ML-DSA algorithm: " + algorithm);
        }
        this.algorithm = algorithm;
    }

    @Override
    public SignatureProvider create(KeycloakSession session) {
        return new MlDsaSignatureProvider(session, algorithm);
    }

    @Override
    public void init(Config.Scope config) {
        // Eagerly install the BC provider so the first sign() call does not
        // race other Keycloak threads through the lazy initialiser.
        BouncyCastlePqcProvider.ensureRegistered();
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // no-op
    }

    @Override
    public void close() {
        // no-op
    }

    @Override
    public String getId() {
        return algorithm;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    /** Factory for {@code ML-DSA-44} (NIST security category 2). */
    public static final class MlDsa44 extends MlDsaSignatureProviderFactory {
        public MlDsa44() { super(PqcAlgorithm.ML_DSA_44); }
    }

    /** Factory for {@code ML-DSA-65} (NIST security category 3 — recommended default). */
    public static final class MlDsa65 extends MlDsaSignatureProviderFactory {
        public MlDsa65() { super(PqcAlgorithm.ML_DSA_65); }
    }

    /** Factory for {@code ML-DSA-87} (NIST security category 5). */
    public static final class MlDsa87 extends MlDsaSignatureProviderFactory {
        public MlDsa87() { super(PqcAlgorithm.ML_DSA_87); }
    }
}
