/*
 * Copyright 2026 ReguOS.
 * Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.pqcext;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.security.Security;

/**
 * Idempotent JCA provider registration helper.
 *
 * <p>BouncyCastle 1.79+ ships ML-DSA inside the main {@link
 * BouncyCastleProvider} (under {@code org.bouncycastle.jcajce.provider.asymmetric.MLDSA}),
 * so the legacy {@code BouncyCastlePQCProvider} is no longer required for the
 * algorithms we ship. We still keep this helper centralised so the v0.2
 * liboqs-backed swap-in only has to change one file.</p>
 *
 * <p>This class is safe to call from many threads; {@link Security#addProvider}
 * is a no-op when the named provider is already installed.</p>
 */
public final class BouncyCastlePqcProvider {

    private static volatile boolean initialised = false;

    private BouncyCastlePqcProvider() {
    }

    /**
     * Ensures the BouncyCastle JCA provider is installed. Returns the provider
     * instance Keycloak should pass to {@code Signature.getInstance(...)} and
     * {@code KeyPairGenerator.getInstance(...)}.
     */
    public static Provider ensureRegistered() {
        if (!initialised) {
            synchronized (BouncyCastlePqcProvider.class) {
                if (!initialised) {
                    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                        Security.addProvider(new BouncyCastleProvider());
                    }
                    initialised = true;
                }
            }
        }
        Provider p = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        if (p == null) {
            // Defence in depth: another thread removed it after we checked.
            p = new BouncyCastleProvider();
            Security.addProvider(p);
        }
        return p;
    }

    /**
     * The JCA provider name to pass to {@code Signature.getInstance(alg, name)}.
     */
    public static String providerName() {
        return BouncyCastleProvider.PROVIDER_NAME;
    }
}
