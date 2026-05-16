# reguos-keycloak

Keycloak SPI extensions for ReguOS:

- **`agent-trust`** - Plan 10 AI Agent Trust Layer. Agent identity,
  scope-bounded delegation, audit trail of every machine-acting-as-human
  decision. v0.1 demo - see `docs/agent-trust-spec.md` for honest limits.
- **`pqc-ext`** - Plan 16 placeholder for ML-KEM / ML-DSA Keycloak signing
  keys via OpenSSL 3.5 + liboqs. Not yet started; see module README.

Apache 2.0. Built against Keycloak 26.x on Java 21.

## Build

```
mvn -pl agent-trust test       # unit tests
mvn -pl agent-trust package    # produces target/agent-trust-0.1.0.jar
```

The `agent-trust-0.1.0.jar` drops into a Keycloak server's `providers/`
directory; restart Keycloak to register the SPIs.

## Demo flow

After dropping the jar and restarting:

1. In Admin Console -> User Federation, add the `agent-identity`
   provider (any name).
2. In Events -> Config, add `agent-trust-audit` to "Event Listeners".
3. Get a realm-admin bearer token via the standard Keycloak token endpoint.

Then exercise the JAX-RS endpoints (replace `$REALM`, `$KC`, `$TOKEN`):

```bash
# Issue a delegation grant
curl -sX POST "$KC/realms/$REALM/agent-trust/delegate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "principalUserId": "<user-uuid>",
        "agentId": "agent-mailer-001",
        "scopes": ["email:send", "calendar:read"],
        "expiresAt": "2026-12-31T23:59:59Z"
      }'
# -> {"grantId":"...","auditTrailId":"...","token":"eyJ..."}

# Verify a token + requested scopes (resource servers call this)
curl -sX POST "$KC/realms/$REALM/agent-trust/verify" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"token":"<token>", "requestedScopes":["email:send"]}'

# Revoke
curl -sX POST "$KC/realms/$REALM/agent-trust/revoke" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"grantId":"<grantId>"}'

# Read the audit ring (in-memory, last 1024 entries)
curl -s "$KC/realms/$REALM/agent-trust/audit" \
  -H "Authorization: Bearer $TOKEN"
```

Every state transition also writes a single line of structured JSON to
the Keycloak server's stdout, prefixed `agent-trust-audit`.

## Repo layout

```
reguos-keycloak/
  pom.xml              parent POM
  agent-trust/         Plan 10 SPI
  pqc-ext/             Plan 16 placeholder
  docs/
    agent-trust-spec.md   threat model, token shape, scopes, audit, limits
```

## Status / non-goals

v0.1 is the demo offered to prospects in
`ai-gold-rush/10-agent-trust-layer/validation/README.md` ("happy to demo
working flow"). It is intentionally not production-ready; see
`docs/agent-trust-spec.md` "Known v0.1 limitations" for what to expect
in v0.2 / v0.3.
