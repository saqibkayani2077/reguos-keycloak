# pqc-ext (Plan 16 v0.1)

ML-DSA (FIPS 204 / Dilithium) post-quantum signing for Keycloak 26.0.5.
Registers three new algorithms - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` -
as both `SignatureProvider`s and realm `KeyProvider`s, so any Keycloak
flow that issues a JWS today can be flipped onto a quantum-resistant
signing key from the Realm Settings UI alone.

## What this v0.1 ships

- `MlDsaSignatureProvider` (one Keycloak `SignatureProvider` per parameter
  set) - sign + verify via BouncyCastle's pure-Java ML-DSA (no JNI, no
  native libs).
- `MlDsaKeyProviderFactory` (`ml-dsa-generated`) - generates a fresh
  ML-DSA key pair on first save and stores it inside the realm component
  model as Base64-PKCS8 / Base64-X.509.
- `ImportedMlDsaKeyProviderFactory` (`ml-dsa-imported`) - accepts an
  existing PKCS8 private key (PEM or raw base64) for migration scenarios.
- `BouncyCastlePqcProvider` - idempotent JCA provider registration helper.

## Tech decision: BouncyCastle, not liboqs

For v0.1 we ship BouncyCastle 1.84's ML-DSA implementation. BC 1.79+
moved ML-DSA into the main provider (`org.bouncycastle.jcajce.provider.asymmetric.MLDSA`),
exposing JCA names `ML-DSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.

| Lever | BouncyCastle (chosen for v0.1) | liboqs (deferred to v0.2) |
| ----- | ------------------------------ | ------------------------- |
| Footprint | Pure Java, ships in the JAR | Native (`.so`/`.dll`/`.dylib`) per OS+arch |
| Distribution | One JAR, drop into `providers/` | JNI bindings + 3-5 native binaries to track |
| FIPS posture | BC FIPS module is a separate, cert-pending build | OpenSSL 3.5 PQC provider has a FIPS path |
| CVE surface | Java-only, follows BC release cadence | Tracks a moving liboqs target |
| Performance | Fine for token signing throughput | Faster, but only matters at >1k sign/sec |

The Keycloak community itself is debating BC vs liboqs for the eventual
upstream PQC support. For "happy to demo a working extension" credibility
in PQC readiness assessments, BC is the right starting point.

The v0.2 swap-in path:

1. Replace the `BouncyCastlePqcProvider` helper with a thin shim that
   loads OpenSSL 3.5's PQC provider through a JNI binding (e.g.
   bcgit's `bc-pqc-jni` or a custom JNA wrapper around the OQS provider
   when OpenSSL is built with `-DOQS_PROVIDER_BUILD_TESTS=OFF`).
2. Keep the existing `MlDsaSignatureProvider` / `MlDsaKeyProvider` shape;
   only the JCA name lookup changes.
3. Add a `pqc-ext-native` Maven classifier per OS+arch so operators
   choose a JAR matching their Keycloak host.

## Build

```
mvn -pl pqc-ext package
# -> pqc-ext/target/pqc-ext-0.1.0.jar
```

Java 21, Maven 3.9+. The shaded BouncyCastle JAR is **not** bundled - it
is declared as a `compile` dependency on `bcprov-jdk18on:1.84` and
`bcpkix-jdk18on:1.84` and Keycloak resolves it from the providers
classpath. If your Keycloak host already ships a BC version, ensure it
is 1.79 or newer (older BC does not have ML-DSA in the main provider).

## Register in a realm

1. Drop `pqc-ext-0.1.0.jar` (and `bcprov-jdk18on-1.84.jar` +
   `bcpkix-jdk18on-1.84.jar` if not already present) into Keycloak's
   `providers/` directory.
2. Restart Keycloak. The build step (`kc.sh build`) should report two
   new `KeyProviderFactory` entries (`ml-dsa-generated`, `ml-dsa-imported`)
   and three new `SignatureProviderFactory` entries (`ML-DSA-44`,
   `ML-DSA-65`, `ML-DSA-87`).
3. In the Admin Console: **Realm settings -> Keys -> Providers -> Add
   provider -> ml-dsa-generated**. Set:
   - Algorithm: pick one of `ML-DSA-44` (NIST cat 2), `ML-DSA-65`
     (cat 3, recommended), `ML-DSA-87` (cat 5).
   - Priority: higher than the existing RSA/EC keys to make ML-DSA the
     active signing key for that algorithm. (Keycloak still picks RS256
     for OIDC token signing unless you also change the realm's
     "Default Signature Algorithm" to one of the ML-DSA names.)
   - Enabled / Active: on.
4. Save. The factory generates a fresh key on first save and persists it
   inside the realm component model.

To migrate an existing ML-DSA key from another realm or an HSM export,
use `ml-dsa-imported` instead and paste the PKCS8 private key (PEM or
base64).

## Demo curl

Once a realm has an active `ml-dsa-generated` key and you have set the
realm's signing algorithm to (say) `ML-DSA-65`, the JWKS endpoint will
expose the public half:

```bash
curl -s "$KC/realms/$REALM/protocol/openid-connect/certs" | jq '.keys[] | select(.alg=="ML-DSA-65")'
```

Expected output (truncated):

```json
{
  "kid": "...",
  "kty": "ML-DSA",
  "alg": "ML-DSA-65",
  "use": "sig",
  "x5c": null
}
```

A token issued by the realm will then have `"alg":"ML-DSA-65"` in its
JWS header, signed with the ML-DSA private key.

## Use as agent-trust signing alg (v0.2 spec, not yet wired)

The sister module `agent-trust` currently issues unsigned (`alg: none`)
delegation tokens, flagged in `docs/agent-trust-spec.md` as a v0.1
limitation. In v0.2 the wiring will be:

```java
// inside AgentTrustResource.encodeToken (current method, schematic):
SignatureProvider sigProvider =
        session.getProvider(SignatureProvider.class, "ML-DSA-65");
SignatureSignerContext signer = sigProvider.signer();

String header = "{\"typ\":\"JWT\",\"alg\":\"ML-DSA-65\",\"kid\":\""
        + signer.getKid() + "\"}";
String payload = ... // the existing claims block
String signingInput = base64Url(header) + "." + base64Url(payload);
byte[] sig = signer.sign(signingInput.getBytes(StandardCharsets.UTF_8));
return signingInput + "." + base64Url(sig);
```

The realm operator selects the signing algorithm by adding the relevant
`ml-dsa-generated` key provider; `agent-trust` only needs the algorithm
name (configurable per realm or hard-coded to `ML-DSA-65` as a
sensible default). No code change is required in this `pqc-ext` module
for that integration.

## Algorithm name caveat (JOSE registration)

The IETF COSE/JOSE registrations for ML-DSA are still in draft
(`draft-ietf-cose-dilithium`, `draft-ietf-jose-pqc-mldsa`). Until those
RFCs ship and IANA publishes canonical `alg` strings, this module uses
the literal NIST parameter-set names (`ML-DSA-44` etc.) as both
Keycloak's internal algorithm identifier and the JWS header `alg` value.
Tokens issued today **may** need a header rewrite in v0.2 once IANA
registers the canonical strings.

## Tests

```
mvn -pl pqc-ext test
# Tests run: 13, Failures: 0, Errors: 0, Skipped: 0
```

Coverage:

- Sign + verify round-trip for each parameter set (44 / 65 / 87).
- Tampered-signature negative test.
- Wrong-public-key negative test.
- KeyProviderFactory ServiceLoader registration check.
- Generated key carries the correct NIST OID
  (`id-ml-dsa-65`, `id-ml-dsa-44`).
- Imported key factory accepts base64 PKCS8.
- Imported key factory rejects missing private key with
  `ComponentValidationException`.

## Known v0.1 limitations

- ML-KEM (FIPS 203 / Kyber) for TLS handshake KEM is **not** in this
  module. ML-DSA is for signing JWTs; ML-KEM is for hybrid TLS key
  exchange and belongs in a v0.2 `pqc-tls` module that wraps Quarkus's
  TLS configuration, not Keycloak's signing SPI.
- Hybrid (classical + ML-DSA dual signature) is not implemented. The
  intended approach is a `HybridSignatureProvider` that wraps two
  `SignatureSignerContext`s and concatenates / structures their outputs
  per `draft-ounsworth-pq-composite-sigs`.
- The imported-key factory's public-key derivation uses reflection
  against BC's `BCMLDSAPrivateKey.getPublicKey()`. If BouncyCastle
  renames or removes that method, supply the public key explicitly via
  the `publicKeyPem` field.
- The JWK `kty` advertised on the JWKS endpoint is the literal string
  `"ML-DSA"`. Once IANA registers the canonical `kty`, this module
  will need a one-line update in `PqcAlgorithm.KEY_TYPE_ML_DSA`.

## Status

v0.1, demo-ready. Built for the credibility magnet on PQC readiness
assessments under Plan 16 (Post-Quantum Cryptography Migration
Infrastructure). Not yet hardened for production OIDC traffic - in
particular, no key rotation testing under load, no FIPS 140-3 module
boundary, and the audit-log integration that `agent-trust` provides is
not wired through to ML-DSA key creation events.
