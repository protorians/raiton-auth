import {defineCommand, defineQuery, t} from "raiton/contracts"

const ctx = {
  ip: t.optional(t.string()),
  deviceId: t.optional(t.string()),
  userAgent: t.optional(t.string()),
  requestId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

// Identity ------------------------------------------------------------------

export const SignUpCommand = defineCommand({
  name: "auth.identity.sign-up",
  version: 1,
  payload: t.object({
    email: t.optional(t.string()),
    username: t.optional(t.string()),
    phone: t.optional(t.string()),
    password: t.string(),
    profile: t.optional(t.any()),
    tenantId: t.optional(t.string()),
  }),
})

export const SignInCommand = defineCommand({
  name: "auth.identity.sign-in",
  version: 1,
  payload: t.object({
    identifier: t.string(),
    password: t.string(),
    tenantId: t.optional(t.string()),
    ...ctx,
  }),
})

export const RefreshSessionCommand = defineCommand({
  name: "auth.identity.refresh",
  version: 1,
  payload: t.object({refreshToken: t.string(), ...ctx}),
})

export const LogoutCommand = defineCommand({
  name: "auth.identity.logout",
  version: 1,
  payload: t.object({sessionId: t.string(), ...ctx}),
})

export const RevokeSessionCommand = defineCommand({
  name: "auth.identity.revoke-session",
  version: 1,
  payload: t.object({userId: t.string(), sessionId: t.string(), actorId: t.optional(t.string()), ...ctx}),
})

export const RevokeAllSessionsCommand = defineCommand({
  name: "auth.identity.revoke-all-sessions",
  version: 1,
  payload: t.object({userId: t.string(), exceptSessionId: t.optional(t.string()), actorId: t.optional(t.string()), ...ctx}),
})

export const ChangePasswordCommand = defineCommand({
  name: "auth.identity.change-password",
  version: 1,
  payload: t.object({
    userId: t.string(),
    oldPassword: t.string(),
    newPassword: t.string(),
    currentSessionId: t.optional(t.string()),
    ...ctx,
  }),
})

export const SetPinCommand = defineCommand({
  name: "auth.identity.set-pin",
  version: 1,
  payload: t.object({userId: t.string(), pin: t.string(), oldPin: t.optional(t.string()), ...ctx}),
})

export const VerifyPinCommand = defineCommand({
  name: "auth.identity.verify-pin",
  version: 1,
  payload: t.object({userId: t.string(), pin: t.string()}),
})

export const CompleteMfaCommand = defineCommand({
  name: "auth.identity.complete-mfa",
  version: 1,
  payload: t.object({mfaToken: t.string(), code: t.string(), ...ctx}),
})

export const UpdateProfileCommand = defineCommand({
  name: "auth.identity.update-profile",
  version: 1,
  payload: t.object({
    userId: t.string(),
    profile: t.optional(t.any()),
    email: t.optional(t.string()),
    username: t.optional(t.string()),
    phone: t.optional(t.string()),
  }),
})

export const AdminCreateUserCommand = defineCommand({
  name: "auth.identity.admin.create-user",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    email: t.optional(t.string()),
    username: t.optional(t.string()),
    phone: t.optional(t.string()),
    password: t.optional(t.string()),
    temporaryPassword: t.optional(t.boolean()),
    status: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    ...ctx,
  }),
})

export const AdminSetUserStatusCommand = defineCommand({
  name: "auth.identity.admin.set-status",
  version: 1,
  payload: t.object({actorId: t.string(), userId: t.string(), status: t.string(), tenantId: t.optional(t.string()), ...ctx}),
})

export const AdminDeleteUserCommand = defineCommand({
  name: "auth.identity.admin.delete-user",
  version: 1,
  payload: t.object({actorId: t.string(), userId: t.string(), ...ctx}),
})

export const AdminResetPasswordCommand = defineCommand({
  name: "auth.identity.admin.reset-password",
  version: 1,
  payload: t.object({actorId: t.string(), userId: t.string(), ...ctx}),
})

export const GetProfileQuery = defineQuery({
  name: "auth.identity.get-profile",
  version: 1,
  payload: t.object({userId: t.string()}),
})

export const ListSessionsQuery = defineQuery({
  name: "auth.identity.list-sessions",
  version: 1,
  payload: t.object({userId: t.string(), currentSessionId: t.optional(t.string())}),
})

export const ListUsersQuery = defineQuery({
  name: "auth.identity.admin.list-users",
  version: 1,
  payload: t.object({
    search: t.optional(t.string()),
    status: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    limit: t.optional(t.number()),
    offset: t.optional(t.number()),
  }),
})

// Organizations -------------------------------------------------------------

export const CreateOrganizationCommand = defineCommand({
  name: "auth.organizations.create",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    name: t.string(),
    description: t.optional(t.string()),
    code: t.optional(t.string()),
    country: t.optional(t.string()),
    logoUrl: t.optional(t.string()),
    ...ctx,
  }),
})

export const SwitchOrganizationCommand = defineCommand({
  name: "auth.organizations.switch",
  version: 1,
  payload: t.object({userId: t.string(), organizationId: t.string(), ...ctx}),
})

export const InviteMemberCommand = defineCommand({
  name: "auth.organizations.invite",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    target: t.string(),
    roleId: t.optional(t.string()),
    ...ctx,
  }),
})

export const AcceptInvitationCommand = defineCommand({
  name: "auth.organizations.accept-invitation",
  version: 1,
  payload: t.object({userId: t.string(), token: t.string(), ...ctx}),
})

export const AddMemberCommand = defineCommand({
  name: "auth.organizations.add-member",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    userId: t.string(),
    roleId: t.optional(t.string()),
    ...ctx,
  }),
})

export const RemoveMemberCommand = defineCommand({
  name: "auth.organizations.remove-member",
  version: 1,
  payload: t.object({actorId: t.string(), organizationId: t.string(), userId: t.string(), ...ctx}),
})

export const TransferOwnershipCommand = defineCommand({
  name: "auth.organizations.transfer-ownership",
  version: 1,
  payload: t.object({actorId: t.string(), organizationId: t.string(), newOwnerId: t.string(), ...ctx}),
})

export const CreateApiKeyCommand = defineCommand({
  name: "auth.organizations.api-key.create",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    name: t.string(),
    expiresAt: t.optional(t.string()),
    type: t.optional(t.string()),
    ...ctx,
  }),
})

export const RevokeApiKeyCommand = defineCommand({
  name: "auth.organizations.api-key.revoke",
  version: 1,
  payload: t.object({actorId: t.string(), organizationId: t.string(), apiKeyId: t.string(), ...ctx}),
})

export const RotateApiKeyCommand = defineCommand({
  name: "auth.organizations.api-key.rotate",
  version: 1,
  payload: t.object({actorId: t.string(), organizationId: t.string(), apiKeyId: t.string(), ...ctx}),
})

export const SetOrganizationCapabilityCommand = defineCommand({
  name: "auth.organizations.capability.set",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    capabilityId: t.string(),
    state: t.boolean(),
    ...ctx,
  }),
})

export const ListOrganizationsQuery = defineQuery({
  name: "auth.organizations.list-mine",
  version: 1,
  payload: t.object({userId: t.string()}),
})

export const GetCurrentOrganizationQuery = defineQuery({
  name: "auth.organizations.current",
  version: 1,
  payload: t.object({userId: t.string(), organizationId: t.string()}),
})

export const ListMembersQuery = defineQuery({
  name: "auth.organizations.list-members",
  version: 1,
  payload: t.object({
    organizationId: t.string(),
    status: t.optional(t.string()),
    limit: t.optional(t.number()),
    offset: t.optional(t.number()),
  }),
})

export const ListApiKeysQuery = defineQuery({
  name: "auth.organizations.api-key.list",
  version: 1,
  payload: t.object({organizationId: t.string()}),
})

// Access control ------------------------------------------------------------

export const CreateRoleCommand = defineCommand({
  name: "auth.access-control.role.create",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    name: t.string(),
    level: t.number(),
    color: t.optional(t.string()),
    permissions: t.optional(t.array(t.any())),
    ...ctx,
  }),
})

export const UpdateRoleCommand = defineCommand({
  name: "auth.access-control.role.update",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    roleId: t.string(),
    name: t.optional(t.string()),
    level: t.optional(t.number()),
    color: t.optional(t.string()),
    permissions: t.optional(t.array(t.any())),
    status: t.optional(t.string()),
    ...ctx,
  }),
})

export const DeleteRoleCommand = defineCommand({
  name: "auth.access-control.role.delete",
  version: 1,
  payload: t.object({actorId: t.string(), organizationId: t.string(), roleId: t.string(), ...ctx}),
})

export const AssignRoleCommand = defineCommand({
  name: "auth.access-control.role.assign",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    userId: t.string(),
    roleId: t.string(),
    ...ctx,
  }),
})

export const RevokeRoleCommand = defineCommand({
  name: "auth.access-control.role.revoke",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    userId: t.string(),
    roleId: t.string(),
    ...ctx,
  }),
})

export const RegisterModuleCommand = defineCommand({
  name: "auth.access-control.module.register",
  version: 1,
  payload: t.object({
    name: t.string(),
    domains: t.optional(t.array(t.string())),
    parentName: t.optional(t.string()),
    active: t.optional(t.boolean()),
    installed: t.optional(t.boolean()),
  }),
})

export const ListRolesQuery = defineQuery({
  name: "auth.access-control.roles.list",
  version: 1,
  payload: t.object({organizationId: t.optional(t.string())}),
})

export const EffectivePermissionsQuery = defineQuery({
  name: "auth.access-control.permissions.effective",
  version: 1,
  payload: t.object({userId: t.string(), organizationId: t.optional(t.string())}),
})

export const CompareRolesQuery = defineQuery({
  name: "auth.access-control.roles.compare",
  version: 1,
  payload: t.object({roleA: t.string(), roleB: t.string()}),
})

export const ModuleHierarchyQuery = defineQuery({
  name: "auth.access-control.modules.hierarchy",
  version: 1,
  payload: t.object({}),
})

// Preferences and settings --------------------------------------------------

export const SetPreferenceCommand = defineCommand({
  name: "auth.preferences.set",
  version: 1,
  payload: t.object({
    userId: t.string(),
    key: t.string(),
    ...ctx,
    value: t.any(),
    deviceId: t.optional(t.string()),
    tenantId: t.optional(t.string()),
  }),
})

export const DeletePreferenceCommand = defineCommand({
  name: "auth.preferences.delete",
  version: 1,
  payload: t.object({userId: t.string(), key: t.string(), ...ctx, deviceId: t.optional(t.string())}),
})

export const SetOrganizationPreferenceCommand = defineCommand({
  name: "auth.preferences.organization.set",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.string(),
    key: t.string(),
    value: t.any(),
    ...ctx,
  }),
})

export const SetSettingCommand = defineCommand({
  name: "auth.settings.set",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    organizationId: t.optional(t.string()),
    key: t.string(),
    scope: t.string(),
    value: t.any(),
    ...ctx,
    module: t.optional(t.string()),
    deviceId: t.optional(t.string()),
    userId: t.optional(t.string()),
  }),
})

export const SyncPreferencesCommand = defineCommand({
  name: "auth.preferences.sync",
  version: 1,
  payload: t.object({
    userId: t.string(),
    entries: t.array(t.object({
      key: t.string(),
      value: t.any(),
      deviceId: t.optional(t.string()),
      updatedAt: t.optional(t.string()),
    })),
    organizationId: t.optional(t.string()),
    ...ctx,
  }),
})

export const ImportPreferencesCommand = defineCommand({
  name: "auth.preferences.import",
  version: 1,
  payload: t.object({
    userId: t.string(),
    document: t.any(),
    organizationId: t.optional(t.string()),
    ...ctx,
  }),
})

export const ListPreferencesQuery = defineQuery({
  name: "auth.preferences.list",
  version: 1,
  payload: t.object({userId: t.string(), organizationId: t.optional(t.string()), deviceId: t.optional(t.string())}),
})

export const ResolveSettingQuery = defineQuery({
  name: "auth.settings.resolve",
  version: 1,
  payload: t.object({
    userId: t.string(),
    key: t.string(),
    deviceId: t.optional(t.string()),
    organizationId: t.optional(t.string()),
    module: t.optional(t.string()),
  }),
})

export const ExportPreferencesQuery = defineQuery({
  name: "auth.preferences.export",
  version: 1,
  payload: t.object({userId: t.string(), organizationId: t.optional(t.string())}),
})

// Federation, MFA, OAuth ----------------------------------------------------

export const RequestOtpCommand = defineCommand({
  name: "auth.federation.otp.request",
  version: 1,
  payload: t.object({contact: t.string(), channel: t.string(), purpose: t.optional(t.string()), ...ctx}),
})

export const VerifyOtpCommand = defineCommand({
  name: "auth.federation.otp.verify",
  version: 1,
  payload: t.object({contact: t.string(), channel: t.string(), code: t.string(), purpose: t.optional(t.string()), ...ctx}),
})

export const EnrollTotpCommand = defineCommand({
  name: "auth.federation.totp.enroll",
  version: 1,
  payload: t.object({userId: t.string(), ...ctx}),
})

export const VerifyTotpEnrollmentCommand = defineCommand({
  name: "auth.federation.totp.verify",
  version: 1,
  payload: t.object({userId: t.string(), factorId: t.string(), code: t.string(), ...ctx}),
})

export const GenerateRecoveryCodesCommand = defineCommand({
  name: "auth.federation.recovery.generate",
  version: 1,
  payload: t.object({userId: t.string(), ...ctx}),
})

export const RegisterWebAuthnCommand = defineCommand({
  name: "auth.federation.webauthn.register",
  version: 1,
  payload: t.object({
    userId: t.string(),
    challenge: t.string(),
    credentialId: t.string(),
    publicKey: t.string(),
    counter: t.optional(t.number()),
    transports: t.optional(t.array(t.string())),
    deviceName: t.optional(t.string()),
    ...ctx,
  }),
})

export const AuthenticateWebAuthnCommand = defineCommand({
  name: "auth.federation.webauthn.authenticate",
  version: 1,
  payload: t.object({
    challenge: t.string(),
    credentialId: t.string(),
    counter: t.number(),
    ...ctx,
  }),
})

export const RegisterOAuthClientCommand = defineCommand({
  name: "auth.federation.oauth-client.create",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    name: t.string(),
    type: t.string(),
    redirectUris: t.array(t.string()),
    scopes: t.optional(t.array(t.string())),
    organizationId: t.optional(t.string()),
    ...ctx,
  }),
})

export const AuthorizeOAuthCommand = defineCommand({
  name: "auth.federation.oauth.authorize",
  version: 1,
  payload: t.object({
    userId: t.string(),
    clientId: t.string(),
    redirectUri: t.string(),
    scopes: t.array(t.string()),
    state: t.optional(t.string()),
    codeChallenge: t.string(),
    codeChallengeMethod: t.optional(t.string()),
  }),
})

export const GrantOAuthConsentCommand = defineCommand({
  name: "auth.federation.oauth.consent",
  version: 1,
  payload: t.object({
    userId: t.string(),
    clientId: t.string(),
    redirectUri: t.string(),
    scopes: t.array(t.string()),
    ...ctx,
  }),
})

export const ExchangeOAuthTokenCommand = defineCommand({
  name: "auth.federation.oauth.token",
  version: 1,
  payload: t.object({
    clientId: t.string(),
    grantType: t.string(),
    clientSecret: t.optional(t.string()),
    code: t.optional(t.string()),
    redirectUri: t.optional(t.string()),
    codeVerifier: t.optional(t.string()),
    refreshToken: t.optional(t.string()),
  }),
})

export const RevokeOAuthTokenCommand = defineCommand({
  name: "auth.federation.oauth.revoke",
  version: 1,
  payload: t.object({token: t.string(), ...ctx}),
})

export const ListMfaMethodsQuery = defineQuery({
  name: "auth.federation.mfa.methods",
  version: 1,
  payload: t.object({userId: t.string()}),
})

export const ListOAuthClientsQuery = defineQuery({
  name: "auth.federation.oauth-client.list",
  version: 1,
  payload: t.object({organizationId: t.optional(t.string())}),
})

export const ListOAuthScopesQuery = defineQuery({
  name: "auth.federation.oauth-scope.list",
  version: 1,
  payload: t.object({}),
})

export const OAuthDiscoveryQuery = defineQuery({
  name: "auth.federation.oauth.discovery",
  version: 1,
  payload: t.object({}),
})

export const OAuthUserinfoQuery = defineQuery({
  name: "auth.federation.oauth.userinfo",
  version: 1,
  payload: t.object({accessToken: t.string()}),
})

// Privacy and audit ---------------------------------------------------------

export const PublishDocumentCommand = defineCommand({
  name: "auth.privacy.document.publish",
  version: 1,
  payload: t.object({
    actorId: t.string(),
    type: t.string(),
    version: t.string(),
    language: t.optional(t.string()),
    title: t.string(),
    body: t.string(),
    effectiveAt: t.optional(t.string()),
    mandatoryPurposes: t.optional(t.array(t.string())),
    tenantId: t.optional(t.string()),
    ...ctx,
  }),
})

export const AcceptConsentCommand = defineCommand({
  name: "auth.privacy.consent.accept",
  version: 1,
  payload: t.object({userId: t.string(), documentId: t.string(), purpose: t.string(), ...ctx}),
})

export const RevokeConsentCommand = defineCommand({
  name: "auth.privacy.consent.revoke",
  version: 1,
  payload: t.object({userId: t.string(), purpose: t.string(), ...ctx}),
})

export const RequestExportCommand = defineCommand({
  name: "auth.privacy.export.request",
  version: 1,
  payload: t.object({userId: t.string(), idempotencyKey: t.optional(t.string()), ...ctx}),
})

export const RequestDeletionCommand = defineCommand({
  name: "auth.privacy.deletion.request",
  version: 1,
  payload: t.object({
    userId: t.string(),
    reason: t.optional(t.string()),
    idempotencyKey: t.optional(t.string()),
    ...ctx,
  }),
})

export const CancelPrivacyRequestCommand = defineCommand({
  name: "auth.privacy.request.cancel",
  version: 1,
  payload: t.object({...ctx, userId: t.string(), requestId: t.string()}),
})

export const ExecuteDeletionCommand = defineCommand({
  name: "auth.privacy.deletion.execute",
  version: 1,
  payload: t.object({...ctx, requestId: t.string(), force: t.optional(t.boolean())}),
})

export const PurgeRetentionCommand = defineCommand({
  name: "auth.privacy.retention.purge",
  version: 1,
  payload: t.object({...ctx}),
})

export const ListDocumentsQuery = defineQuery({
  name: "auth.privacy.documents.list",
  version: 1,
  payload: t.object({tenantId: t.optional(t.string())}),
})

export const ListConsentsQuery = defineQuery({
  name: "auth.privacy.consents.list",
  version: 1,
  payload: t.object({userId: t.string(), tenantId: t.optional(t.string())}),
})

export const ListPrivacyRequestsQuery = defineQuery({
  name: "auth.privacy.requests.list",
  version: 1,
  payload: t.object({userId: t.string()}),
})

export const GetPrivacyRequestQuery = defineQuery({
  name: "auth.privacy.requests.get",
  version: 1,
  payload: t.object({userId: t.string(), requestId: t.string()}),
})

export const AuditEventsQuery = defineQuery({
  name: "auth.audit.events.list",
  version: 1,
  payload: t.object({
    actorId: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    type: t.optional(t.string()),
    from: t.optional(t.string()),
    to: t.optional(t.string()),
    limit: t.optional(t.number()),
    offset: t.optional(t.number()),
  }),
})

export const ActivitiesQuery = defineQuery({
  name: "auth.audit.activities.list",
  version: 1,
  payload: t.object({
    userId: t.optional(t.string()),
    tenantId: t.optional(t.string()),
    module: t.optional(t.string()),
    from: t.optional(t.string()),
    to: t.optional(t.string()),
    limit: t.optional(t.number()),
    offset: t.optional(t.number()),
  }),
})

export const DownloadExportQuery = defineQuery({
  name: "auth.privacy.export.download",
  version: 1,
  payload: t.object({token: t.string(), ...ctx}),
})
