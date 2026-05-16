/*
 * Copyright 2026 ReguOS Authors. Licensed under the Apache License, Version 2.0.
 */
package io.reguos.keycloak.agenttrust;

import java.time.Instant;
import java.util.List;

/**
 * Internal audit event passed from {@link DelegationService} to {@link AuditSink}.
 * The wire format emitted by {@link AuditEventListener} is structured JSON;
 * see docs/agent-trust-spec.md "Audit-log shape".
 */
public final class AuditEvent {

    public enum Type {
        ISSUE,
        VERIFY_OK,
        VERIFY_DENY,
        REVOKE
    }

    private final Type type;
    private final String auditTrailId;
    private final String grantId;
    private final String agentId;
    private final String principalUserId;
    private final String actorUserId;
    private final List<String> scopes;
    private final Instant timestamp;

    public AuditEvent(Type type,
                      String auditTrailId,
                      String grantId,
                      String agentId,
                      String principalUserId,
                      String actorUserId,
                      List<String> scopes,
                      Instant timestamp) {
        this.type = type;
        this.auditTrailId = auditTrailId;
        this.grantId = grantId;
        this.agentId = agentId;
        this.principalUserId = principalUserId;
        this.actorUserId = actorUserId;
        this.scopes = scopes == null ? List.of() : List.copyOf(scopes);
        this.timestamp = timestamp;
    }

    public Type getType() { return type; }
    public String getAuditTrailId() { return auditTrailId; }
    public String getGrantId() { return grantId; }
    public String getAgentId() { return agentId; }
    public String getPrincipalUserId() { return principalUserId; }
    public String getActorUserId() { return actorUserId; }
    public List<String> getScopes() { return scopes; }
    public Instant getTimestamp() { return timestamp; }
}
