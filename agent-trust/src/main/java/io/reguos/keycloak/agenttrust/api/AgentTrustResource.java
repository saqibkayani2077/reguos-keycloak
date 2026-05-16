/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.reguos.keycloak.agenttrust.AuditEvent;
import io.reguos.keycloak.agenttrust.AuditEventListener;
import io.reguos.keycloak.agenttrust.DelegationGrant;
import io.reguos.keycloak.agenttrust.DelegationService;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.crypto.AsymmetricSignatureProvider;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * JAX-RS endpoints exposed at
 * {@code /realms/{realm}/agent-trust/...}.
 *
 * <ul>
 *   <li>{@code POST /delegate} - issue a grant; body
 *       {@code {principalUserId, agentId, scopes, expiresAt}}.</li>
 *   <li>{@code POST /verify}   - verify a delegation token; body
 *       {@code {token, requestedScopes}}.</li>
 *   <li>{@code POST /revoke}   - revoke by grant id; body {@code {grantId}}.</li>
 *   <li>{@code GET  /audit}    - return the in-memory audit ring as JSON.</li>
 * </ul>
 *
 * <p>Authentication: every endpoint requires a Keycloak bearer token whose
 * subject has the realm-management role {@code realm-admin} (validated via
 * {@link AppAuthManager}). A future {@code agent-trust-issuer} role will
 * provide finer-grained delegation.
 *
 * <p>Token format (v0.2): RS256-signed JWT. The header carries
 * {@code {alg, kid, typ}}; {@code kid} resolves to the realm's active
 * RS256 signing key managed by Keycloak's standard KeyManager. The body
 * carries standard claims ({@code iss}, {@code sub}, {@code aud},
 * {@code iat}, {@code exp}) plus the agent-trust extension claims
 * ({@code agt}, {@code dlg_id}, {@code dlg_scopes}, {@code dlg_exp}).
 * Verification re-checks the signature with the realm's published JWKS
 * (lookup by kid) before consulting the JPA grant store.
 */
@Path("")
public class AgentTrustResource {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Audience claim required on every delegation token. */
    static final String EXPECTED_AUDIENCE = "reguos-agent-trust";

    /** Algorithm we sign with; Keycloak RealmKeyMappers must publish RS256. */
    private static final String SIGNING_ALG = org.keycloak.crypto.Algorithm.RS256;

    private final KeycloakSession session;
    private final DelegationService delegationService;
    private final AuditEventListener auditSink;

    public AgentTrustResource(KeycloakSession session,
                              DelegationService delegationService,
                              AuditEventListener auditSink) {
        this.session = session;
        this.delegationService = delegationService;
        this.auditSink = auditSink;
    }

    @POST
    @Path("delegate")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response delegate(@Context HttpHeaders headers, DelegateRequest body) {
        AuthenticationManager.AuthResult auth = requireRealmAdmin(headers);
        if (body == null || body.agentId == null || body.scopes == null
                || body.scopes.isEmpty() || body.expiresAt == null
                || body.principalUserId == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing required field"))
                    .build();
        }
        Instant exp = Instant.parse(body.expiresAt);
        DelegationGrant grant = delegationService.issueGrant(
                body.principalUserId, body.agentId, body.scopes, exp,
                auth.getUser().getId());

        String token = encodeToken(session, grant, session.getContext().getRealm());
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("grantId", grant.getId());
        resp.put("auditTrailId", grant.getAuditTrailId());
        resp.put("token", token);
        return Response.ok(resp).build();
    }

    @POST
    @Path("verify")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response verify(@Context HttpHeaders headers, VerifyRequest body) {
        requireRealmAdmin(headers);
        if (body == null || body.token == null || body.requestedScopes == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing required field"))
                    .build();
        }

        RealmModel realm = session.getContext().getRealm();
        VerifyOutcome verified = verifyTokenSignatureAndClaims(session, realm, body.token);
        if (!verified.ok) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(
                            "error", verified.errorCode,
                            "error_description", verified.errorDescription))
                    .build();
        }

        Optional<DelegationGrant> grant =
                delegationService.verifyGrant(verified.grantId, body.requestedScopes);
        if (grant.isEmpty()) {
            // We have to disambiguate why: revoked, expired, or scope-mismatch.
            Optional<DelegationGrant> existing = delegationService.findGrant(verified.grantId);
            String code;
            String desc;
            if (existing.isEmpty()) {
                code = "grant_revoked_or_missing";
                desc = "no active grant for dlg_id";
            } else if (existing.get().isExpired(Instant.now())) {
                code = "grant_expired";
                desc = "grant past dlg_exp";
            } else {
                code = "scope_not_covered";
                desc = "requested scopes not contained in grant";
            }
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of("error", code, "error_description", desc))
                    .build();
        }
        return Response.ok(toMap(grant.get())).build();
    }

    @POST
    @Path("revoke")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response revoke(@Context HttpHeaders headers, RevokeRequest body) {
        AuthenticationManager.AuthResult auth = requireRealmAdmin(headers);
        if (body == null || body.grantId == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "grantId required"))
                    .build();
        }
        boolean removed = delegationService.revokeGrant(body.grantId, auth.getUser().getId());
        return removed
                ? Response.noContent().build()
                : Response.status(Response.Status.NOT_FOUND).build();
    }

    @GET
    @Path("audit")
    @Produces(MediaType.APPLICATION_JSON)
    public Response audit(@Context HttpHeaders headers) {
        requireRealmAdmin(headers);
        List<Map<String, Object>> out = auditSink.events().stream()
                .map(AgentTrustResource::toAuditMap)
                .toList();
        return Response.ok(out).build();
    }

    // --- helpers -----------------------------------------------------------

    private AuthenticationManager.AuthResult requireRealmAdmin(HttpHeaders headers) {
        RealmModel realm = session.getContext().getRealm();
        AuthenticationManager.AuthResult auth = new AppAuthManager.BearerTokenAuthenticator(session)
                .setRealm(realm)
                .setHeaders(headers)
                .setConnection(session.getContext().getConnection())
                .setUriInfo(session.getContext().getUri())
                .authenticate();
        if (auth == null) {
            throw new NotAuthorizedException("Bearer token required");
        }
        // realm-management.realm-admin is the standard Keycloak realm-admin role.
        var rmClient = realm.getClientByClientId("realm-management");
        if (rmClient == null
                || !auth.getUser().hasRole(rmClient.getRole("realm-admin"))) {
            throw new NotAuthorizedException("realm-admin role required");
        }
        return auth;
    }

    /**
     * Build a signed (RS256) delegation token. Visible (package-private)
     * for tests.
     */
    static String encodeToken(KeycloakSession session, DelegationGrant grant, RealmModel realm) {
        // Resolve the realm's active RS256 signing key.
        KeyWrapper key = session.keys().getActiveKey(realm, KeyUse.SIG, SIGNING_ALG);
        if (key == null) {
            throw new IllegalStateException(
                    "Realm '" + realm.getName() + "' has no active RS256 signing key. "
                  + "Configure a SIG/RS256 key in Realm Settings -> Keys before issuing delegation tokens.");
        }
        SignatureSignerContext signer = new AsymmetricSignatureProvider(session, SIGNING_ALG).signer(key);

        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", resolveIssuer(session, realm));
        claims.put("sub", grant.getPrincipalUserId());
        claims.put("aud", EXPECTED_AUDIENCE);
        claims.put("iat", grant.getCreatedAt().getEpochSecond());
        claims.put("exp", grant.getExpiresAt().getEpochSecond());
        claims.put("agt", grant.getAgentId());
        claims.put("dlg_id", grant.getId());
        claims.put("dlg_scopes", grant.getScopes());
        claims.put("dlg_exp", grant.getExpiresAt().getEpochSecond());

        return new JWSBuilder()
                .type("JWT")
                .kid(key.getKid())
                .jsonContent(claims)
                .sign(signer);
    }

    /**
     * Verify signature, header alg/kid, iss/aud/exp. Returns a structured
     * outcome with an error code for the 401 body. Package-private for tests.
     */
    static VerifyOutcome verifyTokenSignatureAndClaims(KeycloakSession session,
                                                      RealmModel realm,
                                                      String token) {
        if (token == null || token.isBlank()) {
            return VerifyOutcome.fail("token_missing", "no token supplied");
        }
        JWSInput jws;
        try {
            jws = new JWSInput(token);
        } catch (Exception e) {
            return VerifyOutcome.fail("token_malformed", "could not parse JWS: " + e.getMessage());
        }
        var header = jws.getHeader();
        if (header == null || header.getAlgorithm() == null) {
            return VerifyOutcome.fail("alg_missing", "JWS header missing alg");
        }
        // Reject alg:none and anything not RS256. Keycloak's Algorithm enum lists
        // "none" as a valid token but we never want to honour it here.
        if (!SIGNING_ALG.equals(header.getRawAlgorithm())) {
            return VerifyOutcome.fail(
                    "alg_not_allowed",
                    "expected " + SIGNING_ALG + ", got " + header.getRawAlgorithm());
        }
        String kid = header.getKeyId();
        if (kid == null || kid.isBlank()) {
            return VerifyOutcome.fail("kid_missing", "JWS header missing kid");
        }

        KeyWrapper key = session.keys().getKey(realm, kid, KeyUse.SIG, SIGNING_ALG);
        if (key == null) {
            return VerifyOutcome.fail("kid_unknown", "no realm key with kid=" + kid);
        }
        try {
            SignatureVerifierContext verifier =
                    new AsymmetricSignatureProvider(session, SIGNING_ALG).verifier(key);
            boolean valid = verifier.verify(jws.getEncodedSignatureInput().getBytes(),
                                            jws.getSignature());
            if (!valid) {
                return VerifyOutcome.fail("signature_invalid", "signature did not verify");
            }
        } catch (Exception e) {
            return VerifyOutcome.fail("signature_invalid", "verifier threw: " + e.getMessage());
        }

        Map<String, Object> claims;
        try {
            claims = MAPPER.readValue(jws.getContent(), Map.class);
        } catch (Exception e) {
            return VerifyOutcome.fail("payload_malformed", "could not parse payload: " + e.getMessage());
        }
        Object iss = claims.get("iss");
        if (!resolveIssuer(session, realm).equals(iss)) {
            return VerifyOutcome.fail("iss_mismatch", "token iss does not match this realm");
        }
        Object aud = claims.get("aud");
        if (!EXPECTED_AUDIENCE.equals(aud)) {
            return VerifyOutcome.fail("aud_mismatch", "aud must be " + EXPECTED_AUDIENCE);
        }
        Object exp = claims.get("exp");
        long expSec = (exp instanceof Number) ? ((Number) exp).longValue() : -1L;
        if (expSec <= 0 || Instant.ofEpochSecond(expSec).isBefore(Instant.now())) {
            return VerifyOutcome.fail("token_expired", "exp in the past");
        }
        Object dlgId = claims.get("dlg_id");
        if (!(dlgId instanceof String) || ((String) dlgId).isBlank()) {
            return VerifyOutcome.fail("dlg_id_missing", "token missing dlg_id");
        }
        return VerifyOutcome.success((String) dlgId);
    }

    private static String resolveIssuer(KeycloakSession session, RealmModel realm) {
        // Prefer the proper Urls.realmIssuer URL when the session has a UriInfo;
        // fall back to a stable string when called outside an HTTP request
        // (e.g. background batch issuance).
        try {
            URI base = session.getContext().getUri().getBaseUri();
            return Urls.realmIssuer(base, realm.getName());
        } catch (Exception ignored) {
            return "agent-trust@" + realm.getName();
        }
    }

    private static Map<String, Object> toMap(DelegationGrant g) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("grantId", g.getId());
        m.put("agentId", g.getAgentId());
        m.put("principalUserId", g.getPrincipalUserId());
        m.put("scopes", g.getScopes());
        m.put("expiresAt", g.getExpiresAt().toString());
        m.put("createdAt", g.getCreatedAt().toString());
        m.put("auditTrailId", g.getAuditTrailId());
        return m;
    }

    private static Map<String, Object> toAuditMap(AuditEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "agent_trust." + e.getType().name().toLowerCase());
        m.put("auditTrailId", e.getAuditTrailId());
        m.put("grantId", e.getGrantId());
        m.put("agentId", e.getAgentId());
        m.put("principalUserId", e.getPrincipalUserId());
        m.put("actorUserId", e.getActorUserId());
        m.put("scopes", e.getScopes());
        m.put("ts", e.getTimestamp().toString());
        return m;
    }

    // --- request DTOs ------------------------------------------------------

    public static class DelegateRequest {
        public String principalUserId;
        public String agentId;
        public List<String> scopes;
        public String expiresAt; // ISO-8601 instant, e.g. 2026-12-31T23:59:59Z
    }

    public static class VerifyRequest {
        public String token;
        public List<String> requestedScopes;
    }

    public static class RevokeRequest {
        public String grantId;
    }

    /** Outcome of the signature+claims phase of /verify. Package-private. */
    static final class VerifyOutcome {
        final boolean ok;
        final String grantId;
        final String errorCode;
        final String errorDescription;

        private VerifyOutcome(boolean ok, String grantId, String code, String desc) {
            this.ok = ok;
            this.grantId = grantId;
            this.errorCode = code;
            this.errorDescription = desc;
        }
        static VerifyOutcome success(String grantId) {
            return new VerifyOutcome(true, grantId, null, null);
        }
        static VerifyOutcome fail(String code, String desc) {
            return new VerifyOutcome(false, null, code, desc);
        }
    }
}
