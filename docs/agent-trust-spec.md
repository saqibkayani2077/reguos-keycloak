# ReguOS Agent Trust Layer - v0.2 spec

> Status: v0.2. JPA-backed persistence and RS256-signed delegation tokens
> are live. Still honest about remaining limits - see "Known v0.2
> limitations" at the bottom before deploying anywhere that matters.

## 1. Threat model

The system protects against the following classes of misuse when an AI
agent acts on a human principal's behalf across organisational boundaries.

| # | Adversary | Capability we deny |
|---|-----------|--------------------|
| T1 | Compromised agent runtime | Acts beyond the scopes the principal authorised |
| T2 | Compromised agent runtime | Acts after the principal revokes |
| T3 | Compromised agent runtime | Acts after expiry |
| T4 | Replaying/intercepting party | Reuses a delegation token whose principal cannot be attributed |
| T5 | Internal auditor reconstructing an incident | Cannot determine which agent did what, on whose behalf, with what scope, when |
| T6 | Cross-org receiver of an agent action | Cannot verify the calling agent's identity is bound to the named human |

Out of scope for v0.1: protection against a malicious Keycloak realm-admin
(they can issue/revoke any grant); confidentiality of the action itself
(transport security is the deployment's responsibility).

## 2. Roles

- **Principal** - human user (Keycloak `UserModel`) on whose behalf the
  agent acts.
- **Agent** - machine actor identified by `agent:<agent-id>`. Surfaced by
  `AgentIdentityProvider` as a read-only `UserModel`.
- **Issuer** - realm-admin (or future `agent-trust-issuer` role) who calls
  `POST /delegate`. May be the principal themselves or an org admin acting
  on the principal's policy.
- **Verifier** - downstream system (resource server, MCP server, mail API)
  that calls `POST /verify` before honouring an agent action.

## 3. Delegation token shape

JWT (RFC 7519). v0.2 signs every token with the realm's active RS256 key
managed by Keycloak's standard `KeyManager`; v0.3+ will add an ML-DSA
hybrid via the `pqc-ext` module. The v0.1 `alg: none` shape is rejected
by the v0.2 verifier (see test `AgentTrustResourceSigningTest.rejectsAlgNoneToken`).

### Header (v0.2)

```json
{ "typ": "JWT", "alg": "RS256", "kid": "<realm's active RS256 key id>" }
```

The `kid` is whatever Keycloak's KeyManager exposes for the realm's
SIG/RS256 entry. Verifiers look up the public key via `realm.getKeyByKid`
on the receiving Keycloak (same realm) and verify before consulting the
delegation store.

### Body

| Claim       | Type            | Meaning |
|-------------|-----------------|---------|
| `iss`       | string          | Realm issuer URL via `Urls.realmIssuer(...)`; falls back to `agent-trust@<realm-name>` in non-HTTP contexts |
| `sub`       | string          | Principal user id (the human) |
| `aud`       | string          | Always `reguos-agent-trust`; verifier rejects mismatches |
| `iat`       | number (epoch s)| Issue time |
| `exp`       | number (epoch s)| Standard JWT expiry; equals `dlg_exp` |
| `agt`       | string          | Agent id (without the `agent:` prefix) |
| `dlg_id`    | string (UUID)   | Grant id - the verify endpoint resolves this server-side |
| `dlg_scopes`| string[]        | Authorised scope tokens (see grammar below) |
| `dlg_exp`   | number (epoch s)| Hard expiry; verify rejects when `now >= dlg_exp` |

### Verifier checks (in order)

1. Parse JWS; reject malformed.
2. Reject any `alg` other than `RS256`.
3. Look up `kid` in the realm's keystore; reject if unknown.
4. Verify the RSA signature with the resolved public key; reject if invalid.
5. Validate `iss` matches this realm, `aud == reguos-agent-trust`, `exp > now`.
6. Check the JPA-persisted grant: NOT revoked (`revoked_at IS NULL`), NOT
   expired (`expires_at > now`), scopes cover `requestedScopes`.

Each failure returns 401 with a typed `error` field: `signature_invalid`,
`kid_unknown`, `alg_not_allowed`, `iss_mismatch`, `aud_mismatch`,
`token_expired`, `grant_revoked_or_missing`, `grant_expired`,
`scope_not_covered`. Test coverage in `AgentTrustResourceTamperingTest`.

The verifier MUST still treat `dlg_scopes` and `dlg_exp` as authoritative
only after server-side `POST /verify` returns 200; the JWT alone is not
sufficient because grants can be revoked before expiry.

## 4. Scope grammar

v0.1 scope tokens are exact-match strings of the form
`<resource>:<action>`. Both segments are lowercase ASCII, no whitespace.

Examples:

- `email:send`
- `email:read`
- `calendar:write`
- `documents:read`
- `payments:initiate`

Verification semantics: a request asking for scopes `S_req` is satisfied
iff `S_req ⊆ S_grant` (set containment, exact-string equality per token).
No wildcards in v0.1.

v0.2 grammar (planned): `<resource>:<action>[:<qualifier>]` plus a single
`*` wildcard at action position only (e.g. `email:*`). Wildcards never
permitted at resource position; `*:*` must always be rejected.

## 5. Audit-log shape and retention

Every state transition emits one structured JSON record on stdout and is
mirrored into an in-memory ring (1024 entries, served via `GET /audit`).
v0.3 will wire this to the realm's standard event store (JPA-backed)
plus optional Splunk/Datadog HEC.

In v0.2 the delegation grant rows themselves are persisted in the realm
JPA datasource and revocation is a soft-delete (`revoked_at` is filled
in, the row stays). This satisfies the audit-immutability requirement
that grants remain replayable for the regulator-mandated retention
window (FCA SYSC 9.1: 7 years; DTAC SaMD: 25 years).

Record schema `reguos.agent_trust.audit/v1`:

```json
{
  "schema": "reguos.agent_trust.audit/v1",
  "event_type": "agent_trust.issue | agent_trust.verify_ok | agent_trust.verify_deny | agent_trust.revoke",
  "audit_trail_id": "uuid",
  "grant_id": "uuid",
  "agent_id": "string-or-null",
  "principal_user_id": "string-or-null",
  "actor_user_id": "string-or-null (issuer or revoker)",
  "scopes": ["email:send", "..."],
  "ts": "2026-05-15T10:00:00Z"
}
```

Retention: minimum 7 years for FCA-regulated principals (FCA SYSC 9.1),
6 years for FOI/UK GDPR contexts, 25 years for clinical AI under DTAC.
The audit sink decides retention; agent-trust does not enforce.

## 6. Revocation semantics

- `POST /revoke` soft-deletes the grant: the row's `revoked_at` column
  is set to the revocation time. Verify calls after revoke return 401
  (typed code `grant_revoked_or_missing`) even if the JWT's `dlg_exp`
  is still in the future.
- v0.2 stores grants in the realm's JPA datasource, so revocation is
  immediate and cluster-wide; every Keycloak node serving the realm
  sees the change on its next `findActiveById` query.
- v0.2 does NOT propagate to verifiers proactively; verifiers learn of
  revocation by next `POST /verify` call. v0.3 may add a webhook.

## 7. Operational sequence (issue/use/verify/revoke)

```
Issuer ----POST /delegate--> Keycloak
                              | issueGrant(...) -> grant + audit ISSUE
                              | encodeToken(grant) -> JWT
       <--{grantId, token}---|

Agent ----calls Resource-----> Resource Server
                                |
Resource Server --POST /verify(token, scopes)--> Keycloak
                                                  | verifyGrant(...) -> grant or empty
                                                  | audit VERIFY_OK or VERIFY_DENY
                                <----200 + grant--|
Resource Server --honours/refuses agent action

Principal/Issuer --POST /revoke(grantId)--> Keycloak
                                            | revokeGrant -> audit REVOKE
```

## 8. Known v0.2 limitations

v0.2 closes the two largest v0.1 cuts (in-memory store and unsigned
tokens). The remaining cuts below are deliberate and tracked.

1. **No agent registry.** Any `agent:<id>` username resolves to a
   synthetic user; there is no enrolment or attestation step. v0.3 adds
   a JPA-backed `AgentEntity` with required-attestation flags.
2. **Realm-admin issuer authorisation only.** v0.3 introduces a
   dedicated `agent-trust-issuer` role and per-agent issue policies.
3. **Exact-match scopes only.** No wildcards, no hierarchy. See
   section 4 for the planned grammar.
4. **No rate limiting.** A compromised admin token can issue unbounded
   grants. v0.3 adds per-realm and per-issuer caps.
5. **stdout audit sink only.** Production must wire Splunk/Datadog/HEC.
6. **No revocation push.** Verifiers must poll. v0.3 adds webhooks.
7. **No PQC.** Cross-reference: `../pqc-ext/README.md`. v0.3+ adds a
   hybrid RS256+ML-DSA signature once `pqc-ext` is realm-key-mapper
   ready.

## 9. Deployment - what changes vs v0.1

- The agent-trust jar is now `agent-trust-0.2.0.jar`. Drop it into
  `/opt/keycloak/providers/` and run `kc.sh build` as before.
- Required DB migration: on the next Keycloak startup, the standard
  Liquibase runner that owns the realm datasource picks up
  `META-INF/jpa-changelog-agent-trust.xml` from our jar and creates
  table `agent_trust_delegation_grants` plus its four indexes. No
  manual SQL is required. Verify by tailing the Keycloak boot log for
  the changeset id `agent-trust-0.2.0-create-grants`.
- Required key configuration: the realm must have at least one ACTIVE
  RS256 SIG key. Most realms already have one (the standard
  `rsa-generated` provider creates one on realm creation). If not,
  add via Admin Console -> Realm settings -> Keys -> Providers ->
  Add provider -> `rsa-generated` (algorithm = RS256, use = sig). The
  delegation endpoint will refuse to issue tokens until this is
  in place; the error message names the missing key.
- v0.1 deployments holding live grants: rolling upgrade is destructive
  for in-flight grants because the v0.1 store was in-memory. Either
  drain the cluster before deploying v0.2, or accept that pending
  grants will need to be re-issued after upgrade. There is no
  in-place migration tooling - the v0.1 store didn't have a schema.
