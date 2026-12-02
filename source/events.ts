import {defineEvent} from "raiton/contracts"
import {t} from "raiton/contracts"
import {EventBus} from "raiton/core"

const envelope = {
  eventId: t.string(),
  occurredAt: t.string(),
  tenantId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const AuthInstallationCompleted = defineEvent({
  name: "auth.installation.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    mode: t.string(),
    capabilities: t.array(t.string()),
    adapter: t.string(),
  }),
})

export const AuthStarted = defineEvent({
  name: "auth.started",
  version: 1,
  payload: t.object({
    ...envelope,
    capabilities: t.array(t.string()),
    adapter: t.string(),
  }),
})

export const AuthUserCreated = defineEvent({
  name: "auth.user.created",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    identifier: t.optional(t.string()),
  }),
})

export const AuthUserStatusChanged = defineEvent({
  name: "auth.user.status.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    status: t.string(),
  }),
})

export const AuthSignInSucceeded = defineEvent({
  name: "auth.sign-in.succeeded",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    sessionId: t.string(),
    strategy: t.string(),
  }),
})

export const AuthSignInFailed = defineEvent({
  name: "auth.sign-in.failed",
  version: 1,
  payload: t.object({
    ...envelope,
    identifierHash: t.optional(t.string()),
    reason: t.string(),
    strategy: t.string(),
  }),
})

export const AuthSessionOpened = defineEvent({
  name: "auth.session.opened",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    sessionId: t.string(),
    deviceId: t.optional(t.string()),
  }),
})

export const AuthSessionRefreshed = defineEvent({
  name: "auth.session.refreshed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    sessionId: t.string(),
  }),
})

export const AuthSessionRevoked = defineEvent({
  name: "auth.session.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    sessionId: t.string(),
    reason: t.optional(t.string()),
  }),
})

export const AuthPasswordChanged = defineEvent({
  name: "auth.password.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
  }),
})

export const AuthPinChanged = defineEvent({
  name: "auth.pin.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
  }),
})

export const AuthAccountLocked = defineEvent({
  name: "auth.account.locked",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.optional(t.string()),
    identifierHash: t.string(),
    until: t.string(),
  }),
})

export const AuthTenantChanged = defineEvent({
  name: "auth.tenant.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    organizationId: t.string(),
    previousOrganizationId: t.optional(t.string()),
  }),
})

export const AuthPermissionDenied = defineEvent({
  name: "auth.permission.denied",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.optional(t.string()),
    permission: t.string(),
    reason: t.string(),
  }),
})

export const AuthRoleChanged = defineEvent({
  name: "auth.role.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    roleId: t.string(),
    action: t.string(),
    organizationId: t.optional(t.string()),
  }),
})

export const AuthRoleAssigned = defineEvent({
  name: "auth.role.assigned",
  version: 1,
  payload: t.object({
    ...envelope,
    roleId: t.string(),
    userId: t.string(),
    organizationId: t.string(),
    action: t.string(),
  }),
})

export const AuthInvitationCreated = defineEvent({
  name: "auth.invitation.created",
  version: 1,
  payload: t.object({
    ...envelope,
    invitationId: t.string(),
    organizationId: t.string(),
    targetHash: t.string(),
  }),
})

export const AuthInvitationAccepted = defineEvent({
  name: "auth.invitation.accepted",
  version: 1,
  payload: t.object({
    ...envelope,
    invitationId: t.string(),
    organizationId: t.string(),
    userId: t.string(),
  }),
})

export const AuthMembershipChanged = defineEvent({
  name: "auth.membership.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    organizationId: t.string(),
    action: t.string(),
  }),
})

export const AuthApiKeyCreated = defineEvent({
  name: "auth.api-key.created",
  version: 1,
  payload: t.object({
    ...envelope,
    apiKeyId: t.string(),
    organizationId: t.string(),
  }),
})

export const AuthApiKeyRevoked = defineEvent({
  name: "auth.api-key.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    apiKeyId: t.string(),
    organizationId: t.string(),
  }),
})

export const AuthPreferenceChanged = defineEvent({
  name: "auth.preference.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    key: t.string(),
    scope: t.string(),
  }),
})

export const AuthSettingChanged = defineEvent({
  name: "auth.setting.changed",
  version: 1,
  payload: t.object({
    ...envelope,
    key: t.string(),
    scope: t.string(),
    organizationId: t.optional(t.string()),
  }),
})

export const AuthOtpRequested = defineEvent({
  name: "auth.otp.requested",
  version: 1,
  payload: t.object({
    ...envelope,
    contactHash: t.string(),
    channel: t.string(),
    purpose: t.optional(t.string()),
  }),
})

export const AuthOtpVerified = defineEvent({
  name: "auth.otp.verified",
  version: 1,
  payload: t.object({
    ...envelope,
    contactHash: t.string(),
    channel: t.string(),
  }),
})

export const AuthMfaEnabled = defineEvent({
  name: "auth.mfa.enabled",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    factorType: t.string(),
  }),
})

export const AuthMfaVerified = defineEvent({
  name: "auth.mfa.verified",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    factorType: t.string(),
  }),
})

export const AuthOAuthConsentGranted = defineEvent({
  name: "auth.oauth.consent.granted",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    clientId: t.string(),
    scopes: t.array(t.string()),
  }),
})

export const AuthOAuthTokenIssued = defineEvent({
  name: "auth.oauth.token.issued",
  version: 1,
  payload: t.object({
    ...envelope,
    clientId: t.string(),
    subject: t.string(),
    familyId: t.string(),
  }),
})

export const AuthOAuthTokenRevoked = defineEvent({
  name: "auth.oauth.token.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    clientId: t.optional(t.string()),
    tokenHash: t.string(),
  }),
})

export const PrivacyDocumentPublished = defineEvent({
  name: "privacy.document.published",
  version: 1,
  payload: t.object({
    ...envelope,
    documentId: t.string(),
    type: t.string(),
    version: t.string(),
  }),
})

export const PrivacyConsentAccepted = defineEvent({
  name: "privacy.consent.accepted",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    documentId: t.string(),
    purpose: t.string(),
  }),
})

export const PrivacyConsentRevoked = defineEvent({
  name: "privacy.consent.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    userId: t.string(),
    documentId: t.string(),
    purpose: t.string(),
  }),
})

export const PrivacyRequestCreated = defineEvent({
  name: "privacy.request.created",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    userId: t.string(),
    type: t.string(),
    reference: t.string(),
  }),
})

export const PrivacyRequestCompleted = defineEvent({
  name: "privacy.request.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    userId: t.string(),
    type: t.string(),
  }),
})

export const PrivacyExportReady = defineEvent({
  name: "privacy.export.ready",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    userId: t.string(),
    expiresAt: t.string(),
  }),
})

export const PrivacyDeletionScheduled = defineEvent({
  name: "privacy.deletion.scheduled",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    userId: t.string(),
    dueAt: t.string(),
  }),
})

export const PrivacyDeletionExecuted = defineEvent({
  name: "privacy.deletion.executed",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    userId: t.string(),
    mode: t.string(),
  }),
})

export const AuditEventRecorded = defineEvent({
  name: "audit.event.recorded",
  version: 1,
  payload: t.object({
    ...envelope,
    auditId: t.string(),
    type: t.string(),
    result: t.string(),
  }),
})

export const SecurityNotificationSent = defineEvent({
  name: "security.notification.sent",
  version: 1,
  payload: t.object({
    ...envelope,
    notificationId: t.string(),
    recipientId: t.string(),
    type: t.string(),
    channel: t.string(),
  }),
})

export const AUTH_EVENTS = {
  AuthInstallationCompleted,
  AuthStarted,
  AuthUserCreated,
  AuthUserStatusChanged,
  AuthSignInSucceeded,
  AuthSignInFailed,
  AuthSessionOpened,
  AuthSessionRefreshed,
  AuthSessionRevoked,
  AuthPasswordChanged,
  AuthPinChanged,
  AuthAccountLocked,
  AuthTenantChanged,
  AuthPermissionDenied,
  AuthRoleChanged,
  AuthRoleAssigned,
  AuthInvitationCreated,
  AuthInvitationAccepted,
  AuthMembershipChanged,
  AuthApiKeyCreated,
  AuthApiKeyRevoked,
  AuthPreferenceChanged,
  AuthSettingChanged,
  AuthOtpRequested,
  AuthOtpVerified,
  AuthMfaEnabled,
  AuthMfaVerified,
  AuthOAuthConsentGranted,
  AuthOAuthTokenIssued,
  AuthOAuthTokenRevoked,
  PrivacyDocumentPublished,
  PrivacyConsentAccepted,
  PrivacyConsentRevoked,
  PrivacyRequestCreated,
  PrivacyRequestCompleted,
  PrivacyExportReady,
  PrivacyDeletionScheduled,
  PrivacyDeletionExecuted,
  AuditEventRecorded,
  SecurityNotificationSent,
}

export interface PublishMetadata {
  tenantId?: string | null
  actorId?: string | null
  correlationId?: string | null
}

/**
 * Thin publication facade. It never owns a second event bus: every event is
 * published on the Raiton EventBus. Failures are surfaced to the caller so a
 * critical notification is never silently lost.
 */
export class AuthEventPublisher {
  public readonly failures: Array<{event: string; message: string}> = []

  async publish(event: {name: string; version: number}, payload: Record<string, unknown>, metadata: PublishMetadata = {}): Promise<boolean> {
    try {
      await EventBus.current.publish(event as any, {
        eventId: crypto.randomUUID(),
        occurredAt: new Date().toISOString(),
        ...(metadata.tenantId ? {tenantId: metadata.tenantId} : {}),
        ...(metadata.actorId ? {actorId: metadata.actorId} : {}),
        ...(metadata.correlationId ? {correlationId: metadata.correlationId} : {}),
        ...payload,
      } as any, metadata.correlationId ? {correlationId: metadata.correlationId} : {})
      return true
    } catch (error: any) {
      this.failures.push({event: `${event.name}@${event.version}`, message: String(error?.message ?? error)})
      return false
    }
  }
}
