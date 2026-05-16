/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProviderFactory;

import java.security.KeyPair;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MlDsaKeyProviderTest {

    @BeforeAll
    static void registerProvider() {
        BouncyCastlePqcProvider.ensureRegistered();
    }

    @Test
    @DisplayName("KeyProviderFactory ServiceLoader registration includes both factories")
    void serviceLoaderFindsFactories() {
        Map<String, KeyProviderFactory> byId = new HashMap<>();
        for (KeyProviderFactory f : ServiceLoader.load(KeyProviderFactory.class)) {
            byId.put(f.getId(), f);
        }
        assertThat(byId).containsKey(MlDsaKeyProviderFactory.ID);
        assertThat(byId).containsKey(ImportedMlDsaKeyProviderFactory.ID);
    }

    @Test
    @DisplayName("ml-dsa-generated factory: validate -> generates keys -> creates a usable KeyWrapper")
    void generatedFactoryRoundTrip() throws Exception {
        MlDsaKeyProviderFactory factory = new MlDsaKeyProviderFactory();
        ComponentModel model = newComponent(MlDsaKeyProviderFactory.ID, PqcAlgorithm.ML_DSA_65);

        // No KeycloakSession/RealmModel needed for this factory's path.
        factory.validateConfiguration(null, null, model);

        assertThat(model.contains(MlDsaKeyProvider.PRIVATE_KEY_ATTR)).isTrue();
        assertThat(model.contains(MlDsaKeyProvider.PUBLIC_KEY_ATTR)).isTrue();

        MlDsaKeyProvider provider = (MlDsaKeyProvider) factory.create(null, model);
        List<KeyWrapper> keys = provider.getKeysStream().toList();
        assertThat(keys).hasSize(1);

        KeyWrapper kw = keys.get(0);
        assertThat(kw.getAlgorithm()).isEqualTo(PqcAlgorithm.ML_DSA_65);
        assertThat(kw.getType()).isEqualTo(PqcAlgorithm.KEY_TYPE_ML_DSA);
        assertThat(kw.getUse()).isEqualTo(KeyUse.SIG);
        assertThat(kw.getStatus()).isEqualTo(KeyStatus.ACTIVE);
        assertThat(kw.getPrivateKey()).isNotNull();
        assertThat(kw.getPublicKey()).isNotNull();
        assertThat(kw.getKid()).isNotBlank();
        assertThat(kw.getProviderId()).isEqualTo(model.getId());
    }

    @Test
    @DisplayName("Generated key has the expected ML-DSA-65 OID embedded in PKCS8/SPKI")
    void generatedKeyCarriesMlDsa65Oid() throws Exception {
        KeyPair pair = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_65);

        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        ASN1ObjectIdentifier pubOid = spki.getAlgorithm().getAlgorithm();

        PrivateKeyInfo pki = PrivateKeyInfo.getInstance(pair.getPrivate().getEncoded());
        ASN1ObjectIdentifier privOid = pki.getPrivateKeyAlgorithm().getAlgorithm();

        assertThat(pubOid).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);
        assertThat(privOid).isEqualTo(NISTObjectIdentifiers.id_ml_dsa_65);
    }

    @Test
    @DisplayName("Generated key with ML-DSA-44 carries the cat-2 OID")
    void generatedKeyMlDsa44Oid() throws Exception {
        KeyPair pair = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_44);
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        assertThat(spki.getAlgorithm().getAlgorithm())
                .isEqualTo(NISTObjectIdentifiers.id_ml_dsa_44);
    }

    @Test
    @DisplayName("ml-dsa-imported factory: validate accepts a base64 PKCS8 private key")
    void importedFactoryAcceptsBase64Pkcs8() throws Exception {
        // Generate a key pair via BC and feed the base64 PKCS8 in as if an
        // operator had pasted it.
        KeyPair pair = MlDsaKeyProvider.generateKeyPair(PqcAlgorithm.ML_DSA_44);
        String pkcs8B64 = java.util.Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        String spkiB64 = java.util.Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());

        ImportedMlDsaKeyProviderFactory factory = new ImportedMlDsaKeyProviderFactory();
        ComponentModel model = newComponent(ImportedMlDsaKeyProviderFactory.ID, PqcAlgorithm.ML_DSA_44);
        model.put(ImportedMlDsaKeyProviderFactory.PRIVATE_KEY_INPUT, pkcs8B64);
        model.put(ImportedMlDsaKeyProviderFactory.PUBLIC_KEY_INPUT, spkiB64);

        factory.validateConfiguration(null, null, model);

        MlDsaKeyProvider provider = (MlDsaKeyProvider) factory.create(null, model);
        Iterator<KeyWrapper> it = provider.getKeysStream().iterator();
        assertThat(it.hasNext()).isTrue();
        KeyWrapper kw = it.next();
        assertThat(kw.getAlgorithm()).isEqualTo(PqcAlgorithm.ML_DSA_44);
        assertThat(kw.getPublicKey().getEncoded()).isEqualTo(pair.getPublic().getEncoded());
    }

    @Test
    @DisplayName("ml-dsa-imported factory: rejects missing private key")
    void importedFactoryRejectsMissingKey() {
        ImportedMlDsaKeyProviderFactory factory = new ImportedMlDsaKeyProviderFactory();
        ComponentModel model = newComponent(ImportedMlDsaKeyProviderFactory.ID, PqcAlgorithm.ML_DSA_65);
        assertThatThrownBy(() -> factory.validateConfiguration(null, null, model))
                .isInstanceOf(ComponentValidationException.class)
                .hasMessageContaining("Private key is required");
    }

    @Test
    @DisplayName("ml-dsa-generated factory: configProperties exposes the algorithm dropdown")
    void generatedFactoryConfigPropertiesIncludeAlgorithm() {
        MlDsaKeyProviderFactory factory = new MlDsaKeyProviderFactory();
        boolean hasAlgorithmList = factory.getConfigProperties().stream()
                .anyMatch(p -> Attributes.ALGORITHM_KEY.equals(p.getName())
                        && p.getOptions() != null
                        && p.getOptions().containsAll(MlDsaKeyProviderFactory.ALGORITHM_OPTIONS));
        assertThat(hasAlgorithmList).isTrue();
    }

    private static ComponentModel newComponent(String providerId, String algorithm) {
        ComponentModel model = new ComponentModel();
        model.setId("test-" + providerId + "-" + algorithm);
        model.setName("test-" + algorithm);
        model.setProviderId(providerId);
        model.setProviderType("org.keycloak.keys.KeyProvider");
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle(Attributes.PRIORITY_KEY, "100");
        config.putSingle(Attributes.ENABLED_KEY, "true");
        config.putSingle(Attributes.ACTIVE_KEY, "true");
        config.putSingle(Attributes.ALGORITHM_KEY, algorithm);
        model.setConfig(config);
        return model;
    }
}
