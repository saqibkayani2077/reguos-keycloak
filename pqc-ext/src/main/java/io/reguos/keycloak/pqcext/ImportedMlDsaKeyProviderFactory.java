/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;

/**
 * Factory that accepts an existing ML-DSA key pair (typically migrated from
 * an HSM export or a previous Keycloak realm). The admin pastes a Base64
 * PKCS8 private key and either a Base64 X.509 SubjectPublicKeyInfo or, if
 * omitted, the public half is recovered by re-deriving from the private key
 * via BouncyCastle's KeyFactory.
 *
 * <p>PEM (BEGIN/END markers) is also accepted: the factory strips PEM
 * armouring before base64 decoding.</p>
 */
public class ImportedMlDsaKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "ml-dsa-imported";
    private static final String HELP_TEXT =
            "Imports an existing ML-DSA private key (PKCS8 base64 or PEM). "
                    + "Used for migrating PQC signing keys between realms or "
                    + "from an HSM-backed exporter.";

    /** Config attribute holding the operator-provided private key. */
    public static final String PRIVATE_KEY_INPUT = "privateKeyPem";
    /** Config attribute holding the operator-provided public key (optional). */
    public static final String PUBLIC_KEY_INPUT = "publicKeyPem";

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
            ProviderConfigurationBuilder.create()
                    .property(Attributes.PRIORITY_PROPERTY)
                    .property(Attributes.ENABLED_PROPERTY)
                    .property(Attributes.ACTIVE_PROPERTY)
                    .property()
                        .name(Attributes.ALGORITHM_KEY)
                        .label("Algorithm")
                        .helpText("ML-DSA parameter set the imported key uses")
                        .type(ProviderConfigProperty.LIST_TYPE)
                        .options(MlDsaKeyProviderFactory.ALGORITHM_OPTIONS)
                        .defaultValue(PqcAlgorithm.ML_DSA_65)
                        .add()
                    .property()
                        .name(PRIVATE_KEY_INPUT)
                        .label("Private key (PEM or base64 PKCS8)")
                        .helpText("ML-DSA private key in PKCS8 form")
                        .type(ProviderConfigProperty.TEXT_TYPE)
                        .add()
                    .property()
                        .name(PUBLIC_KEY_INPUT)
                        .label("Public key (PEM or base64 X.509 SPKI, optional)")
                        .helpText("Optional. If omitted, derived from the private key.")
                        .type(ProviderConfigProperty.TEXT_TYPE)
                        .add()
                    .build();

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new MlDsaKeyProvider(model);
    }

    @Override
    public void init(Config.Scope config) {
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
        return ID;
    }

    @Override
    public String getHelpText() {
        return HELP_TEXT;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        String algorithm = model.get(Attributes.ALGORITHM_KEY);
        if (algorithm == null || !PqcAlgorithm.isMlDsa(algorithm)) {
            throw new ComponentValidationException(
                    "Algorithm must be one of " + MlDsaKeyProviderFactory.ALGORITHM_OPTIONS);
        }
        String privInput = model.get(PRIVATE_KEY_INPUT);
        if (privInput == null || privInput.isBlank()) {
            throw new ComponentValidationException("Private key is required");
        }
        try {
            byte[] privDer = stripArmour(privInput);
            BouncyCastlePqcProvider.ensureRegistered();
            KeyFactory kf = KeyFactory.getInstance(
                    PqcAlgorithm.JCA_ML_DSA, BouncyCastlePqcProvider.providerName());
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));

            byte[] pubDer;
            String pubInput = model.get(PUBLIC_KEY_INPUT);
            if (pubInput != null && !pubInput.isBlank()) {
                pubDer = stripArmour(pubInput);
                // Validate by parsing.
                PublicKey pub = kf.generatePublic(new java.security.spec.X509EncodedKeySpec(pubDer));
                pubDer = pub.getEncoded();
            } else {
                pubDer = derivePublicFromPrivate(priv);
            }
            // Persist the canonical, decoded forms into the runtime attrs the
            // MlDsaKeyProvider reads.
            model.put(MlDsaKeyProvider.PRIVATE_KEY_ATTR,
                    Base64.getEncoder().encodeToString(priv.getEncoded()));
            model.put(MlDsaKeyProvider.PUBLIC_KEY_ATTR,
                    Base64.getEncoder().encodeToString(pubDer));
        } catch (ComponentValidationException cve) {
            throw cve;
        } catch (Exception e) {
            throw new ComponentValidationException(
                    "Failed to parse imported ML-DSA private key: " + e.getMessage(), e);
        }
    }

    private static byte[] stripArmour(String input) {
        String trimmed = input.trim();
        if (trimmed.startsWith("-----BEGIN")) {
            int firstLineEnd = trimmed.indexOf('\n');
            int lastBegin = trimmed.lastIndexOf("-----END");
            if (firstLineEnd > 0 && lastBegin > firstLineEnd) {
                trimmed = trimmed.substring(firstLineEnd + 1, lastBegin);
            }
        }
        // Remove all whitespace including newlines from the body.
        StringBuilder sb = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c != '\n' && c != '\r' && c != ' ' && c != '\t') {
                sb.append(c);
            }
        }
        return Base64.getDecoder().decode(sb.toString());
    }

    /**
     * Derive the public-key DER from a BC ML-DSA private key. BC's ML-DSA
     * private key format embeds the public seed; the cheapest portable way to
     * recover the SPKI is via {@code KeyFactory.translateKey} on the private
     * then querying the matching public, but BC's BCMLDSAPrivateKey exposes
     * a {@code getPublicKey()} convenience. We reflectively call it to avoid
     * an explicit compile-time dep on the internal package.
     */
    private static byte[] derivePublicFromPrivate(PrivateKey priv) {
        try {
            // BCMLDSAPrivateKey exposes getPublicKey() returning BCMLDSAPublicKey.
            java.lang.reflect.Method m = priv.getClass().getMethod("getPublicKey");
            Object pub = m.invoke(priv);
            if (pub instanceof java.security.PublicKey pk) {
                return pk.getEncoded();
            }
            throw new IllegalStateException(
                    "Unexpected public key type recovered from ML-DSA private: "
                            + (pub == null ? "null" : pub.getClass().getName()));
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(
                    "Imported private key does not expose a public-key accessor; "
                            + "supply the public key explicitly via the "
                            + PUBLIC_KEY_INPUT + " field.", e);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(
                    "Failed to derive public key from imported ML-DSA private key", e);
        }
    }
}
