/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

/**
 * Algorithm identifiers for the ML-DSA (FIPS 204 / Dilithium) parameter sets
 * we expose to Keycloak.
 *
 * <p>v0.1 caveat: the JOSE {@code alg} string registration for ML-DSA is still
 * being standardised under
 * {@code draft-ietf-cose-dilithium}/{@code draft-ietf-jose-pqc-mldsa}. Until
 * those drafts reach RFC, we use the literal NIST parameter-set names as both
 * Keycloak's internal algorithm identifier and the JWS header {@code alg}
 * value. Tokens issued today MAY need a header rewrite in v0.2 once IANA
 * publishes the canonical strings.</p>
 */
public final class PqcAlgorithm {

    public static final String ML_DSA_44 = "ML-DSA-44";
    public static final String ML_DSA_65 = "ML-DSA-65";
    public static final String ML_DSA_87 = "ML-DSA-87";

    /** JCA family name BouncyCastle uses for ML-DSA Signature service. */
    public static final String JCA_ML_DSA = "ML-DSA";

    /** Key type advertised in the JWK. NIST has not yet published a {@code kty}
     *  for ML-DSA; we use {@code "ML-DSA"} as a temporary string. Consumers of
     *  the JWK should look at {@code alg} instead. */
    public static final String KEY_TYPE_ML_DSA = "ML-DSA";

    private PqcAlgorithm() {
    }

    /**
     * Returns true if the given algorithm string is one of the ML-DSA
     * parameter sets handled by this module.
     */
    public static boolean isMlDsa(String algorithm) {
        return ML_DSA_44.equals(algorithm)
                || ML_DSA_65.equals(algorithm)
                || ML_DSA_87.equals(algorithm);
    }
}
