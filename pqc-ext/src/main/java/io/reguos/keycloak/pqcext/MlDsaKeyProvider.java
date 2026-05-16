/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.jboss.logging.Logger;
import org.keycloak.common.util.KeyUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.stream.Stream;

/**
 * Realm key provider that exposes a single ML-DSA key pair.
 *
 * <p>Backing storage is the {@link ComponentModel}'s config map (a Keycloak-
 * managed string map persisted in realm storage):</p>
 * <ul>
 *   <li>{@code privateKey} — Base64(PKCS8) of the ML-DSA private key</li>
 *   <li>{@code publicKey}  — Base64(X.509 SubjectPublicKeyInfo) of the public key</li>
 *   <li>{@code algorithm}  — one of ML-DSA-44/65/87</li>
 *   <li>{@code kid}        — JWK key id (auto-generated on first store)</li>
 *   <li>standard Keycloak {@code priority}/{@code enabled}/{@code active} flags</li>
 * </ul>
 *
 * <p>The KeyPair is materialised once per provider instance (Keycloak builds a
 * new instance per session). {@link #getKeysStream()} therefore performs at
 * most one PKCS8 decode per HTTP request, not one per token signing.</p>
 */
public final class MlDsaKeyProvider implements KeyProvider {

    /** Config attribute holding base64(PKCS8) of the ML-DSA private key. */
    public static final String PRIVATE_KEY_ATTR = "privateKey";
    /** Config attribute holding base64(X.509 SPKI) of the ML-DSA public key. */
    public static final String PUBLIC_KEY_ATTR = "publicKey";

    private static final Logger LOG = Logger.getLogger(MlDsaKeyProvider.class);

    private final KeyStatus status;
    private final ComponentModel model;
    private final String algorithm;
    private final KeyWrapper key;

    public MlDsaKeyProvider(ComponentModel model) {
        this.model = model;
        this.algorithm = resolveAlgorithm(model);
        this.status = KeyStatus.from(
                model.get(Attributes.ENABLED_KEY, true),
                model.get(Attributes.ACTIVE_KEY, true));
        this.key = buildKeyWrapper();
    }

    @Override
    public Stream<KeyWrapper> getKeysStream() {
        return Stream.of(key);
    }

    @Override
    public void close() {
        // no-op
    }

    private KeyWrapper buildKeyWrapper() {
        try {
            BouncyCastlePqcProvider.ensureRegistered();
            KeyFactory kf = KeyFactory.getInstance(
                    PqcAlgorithm.JCA_ML_DSA, BouncyCastlePqcProvider.providerName());

            String privB64 = model.get(PRIVATE_KEY_ATTR);
            String pubB64 = model.get(PUBLIC_KEY_ATTR);
            if (privB64 == null || pubB64 == null) {
                throw new IllegalStateException(
                        "ML-DSA key provider component " + model.getId()
                                + " is missing private/public key material");
            }

            PrivateKey priv = kf.generatePrivate(
                    new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privB64)));
            PublicKey pub = kf.generatePublic(
                    new X509EncodedKeySpec(Base64.getDecoder().decode(pubB64)));

            String kid = model.get(Attributes.KID_KEY);
            if (kid == null) {
                kid = KeyUtils.createKeyId(pub);
            }
            long priority = model.get(Attributes.PRIORITY_KEY, 0L);

            return MlDsaKeyWrapper.of(algorithm, kid,
                    new KeyPair(pub, priv), status, model.getId(), priority);
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to materialise ML-DSA key from component " + model.getId(), e);
        }
    }

    private static String resolveAlgorithm(ComponentModel model) {
        String alg = model.get(Attributes.ALGORITHM_KEY);
        if (alg == null || !PqcAlgorithm.isMlDsa(alg)) {
            throw new IllegalStateException(
                    "ML-DSA key provider component " + model.getId()
                            + " has unsupported algorithm: " + alg);
        }
        return alg;
    }

    /* ----- helpers used by the factories during component creation ----- */

    /** Generate a fresh ML-DSA key pair for the requested parameter set. */
    static KeyPair generateKeyPair(String algorithm) throws Exception {
        BouncyCastlePqcProvider.ensureRegistered();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                PqcAlgorithm.JCA_ML_DSA, BouncyCastlePqcProvider.providerName());
        kpg.initialize(parameterSpec(algorithm));
        return kpg.generateKeyPair();
    }

    static MLDSAParameterSpec parameterSpec(String algorithm) {
        switch (algorithm) {
            case PqcAlgorithm.ML_DSA_44: return MLDSAParameterSpec.ml_dsa_44;
            case PqcAlgorithm.ML_DSA_65: return MLDSAParameterSpec.ml_dsa_65;
            case PqcAlgorithm.ML_DSA_87: return MLDSAParameterSpec.ml_dsa_87;
            default:
                throw new IllegalArgumentException("Unsupported ML-DSA algorithm: " + algorithm);
        }
    }

    static String encodeBase64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    static Logger logger() {
        return LOG;
    }
}
