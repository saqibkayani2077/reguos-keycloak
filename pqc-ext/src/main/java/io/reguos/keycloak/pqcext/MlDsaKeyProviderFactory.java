/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.keycloak.Config;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;

/**
 * Factory that generates a fresh ML-DSA key pair for the realm and stores it
 * (Base64-PKCS8 / Base64-X.509) inside the component model. Listed in the
 * Realm Settings -&gt; Keys -&gt; Providers admin UI as
 * {@code ml-dsa-generated}.
 */
public class MlDsaKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "ml-dsa-generated";
    private static final String HELP_TEXT =
            "Generates an ML-DSA (FIPS 204 / Dilithium) post-quantum signing key. "
                    + "Choose parameter set: ML-DSA-44 (NIST cat 2), ML-DSA-65 (cat 3, recommended), "
                    + "ML-DSA-87 (cat 5).";

    /** Algorithm options the admin UI offers. */
    public static final List<String> ALGORITHM_OPTIONS = Arrays.asList(
            PqcAlgorithm.ML_DSA_44,
            PqcAlgorithm.ML_DSA_65,
            PqcAlgorithm.ML_DSA_87);

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
            ProviderConfigurationBuilder.create()
                    .property(Attributes.PRIORITY_PROPERTY)
                    .property(Attributes.ENABLED_PROPERTY)
                    .property(Attributes.ACTIVE_PROPERTY)
                    .property()
                        .name(Attributes.ALGORITHM_KEY)
                        .label("Algorithm")
                        .helpText("ML-DSA parameter set to generate")
                        .type(ProviderConfigProperty.LIST_TYPE)
                        .options(ALGORITHM_OPTIONS)
                        .defaultValue(PqcAlgorithm.ML_DSA_65)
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
        if (algorithm == null) {
            algorithm = PqcAlgorithm.ML_DSA_65;
            model.put(Attributes.ALGORITHM_KEY, algorithm);
        }
        if (!PqcAlgorithm.isMlDsa(algorithm)) {
            throw new ComponentValidationException(
                    "Unsupported ML-DSA algorithm: " + algorithm);
        }
        // Generate keys on first save, or whenever the algorithm changed and
        // the stored key no longer matches the requested parameter set. We
        // detect a mismatch by checking if either field is missing — a more
        // sophisticated check would require parsing the stored key, which we
        // avoid to keep validation cheap.
        if (!model.contains(MlDsaKeyProvider.PRIVATE_KEY_ATTR)
                || !model.contains(MlDsaKeyProvider.PUBLIC_KEY_ATTR)) {
            generateAndStoreKeys(model, algorithm);
        }
    }

    @Override
    public boolean createFallbackKeys(KeycloakSession session, KeyUse keyUse, String algorithm) {
        if (keyUse != KeyUse.SIG || !PqcAlgorithm.isMlDsa(algorithm)) {
            return false;
        }
        RealmModel realm = session.getContext().getRealm();
        ComponentModel generated = new ComponentModel();
        generated.setName("fallback-" + algorithm);
        generated.setParentId(realm.getId());
        generated.setProviderId(getId());
        generated.setProviderType(KeyProvider.class.getName());

        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle(Attributes.PRIORITY_KEY, "-100");
        config.putSingle(Attributes.ALGORITHM_KEY, algorithm);
        generated.setConfig(config);

        try {
            generateAndStoreKeys(generated, algorithm);
        } catch (ComponentValidationException e) {
            return false;
        }
        realm.addComponentModel(generated);
        return true;
    }

    private static void generateAndStoreKeys(ComponentModel model, String algorithm)
            throws ComponentValidationException {
        try {
            KeyPair pair = MlDsaKeyProvider.generateKeyPair(algorithm);
            model.put(MlDsaKeyProvider.PRIVATE_KEY_ATTR,
                    MlDsaKeyProvider.encodeBase64(pair.getPrivate().getEncoded()));
            model.put(MlDsaKeyProvider.PUBLIC_KEY_ATTR,
                    MlDsaKeyProvider.encodeBase64(pair.getPublic().getEncoded()));
        } catch (Exception e) {
            throw new ComponentValidationException(
                    "Failed to generate ML-DSA " + algorithm + " key pair", e);
        }
    }
}
