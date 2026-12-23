import {CommandHandler, QueryHandler} from "raiton/cqrs"
import {Hookable} from "raiton/framework"
import {AuthRuntime, type AuthKernel} from "../kernel.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import type {RequestContext} from "../services/identity.ts"
import * as C from "./contracts.ts"

function kernel(): AuthKernel {
  return AuthRuntime.require()
}

function ctxOf(payload: Record<string, any>): RequestContext {
  return {
    ip: payload.ip,
    deviceId: payload.deviceId,
    userAgent: payload.userAgent,
    requestId: payload.requestId,
    correlationId: payload.correlationId,
  }
}

function isSystemActor(actorId?: string): boolean {
  return !actorId || actorId === "system" || actorId === "cli"
}

async function assertPlatformAdmin(auth: AuthKernel, actorId?: string): Promise<void> {
  if (isSystemActor(actorId)) return
  const memberships = await auth.adapter.memberships.findMany({userId: actorId!, status: "active"})
  for (const membership of memberships) {
    if (await auth.accessControl.isAdministrator(actorId!, membership.organizationId)) return
  }
  throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED, {hint: "Administrateur plateforme requis."})
}

async function assertOrgCan(auth: AuthKernel, actorId: string | undefined, organizationId: string, domain: string, action: string, ctx: Record<string, any>): Promise<void> {
  if (isSystemActor(actorId)) return
  await auth.accessControl.assertCan(actorId!, organizationId, domain, action, ctx)
}

// Identity ------------------------------------------------------------------

@Hookable()
@CommandHandler(C.SignUpCommand)
export class SignUpHandler {
  async handle(message: any) {
    return kernel().identity.signUp(message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.SignInCommand)
export class SignInHandler {
  async handle(message: any) {
    return kernel().identity.signIn(message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.RefreshSessionCommand)
export class RefreshSessionHandler {
  async handle(message: any) {
    return kernel().identity.refresh(message.payload.refreshToken, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.LogoutCommand)
export class LogoutHandler {
  async handle(message: any) {
    await kernel().identity.logout(message.payload.sessionId, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.RevokeSessionCommand)
export class RevokeSessionHandler {
  async handle(message: any) {
    await kernel().identity.revokeSession(message.payload.userId, message.payload.sessionId, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.RevokeAllSessionsCommand)
export class RevokeAllSessionsHandler {
  async handle(message: any) {
    await kernel().identity.revokeAllSessions(
      message.payload.userId,
      message.payload.exceptSessionId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.ChangePasswordCommand)
export class ChangePasswordHandler {
  async handle(message: any) {
    await kernel().identity.changePassword(
      message.payload.userId,
      message.payload.oldPassword,
      message.payload.newPassword,
      message.payload.currentSessionId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.SetPinCommand)
export class SetPinHandler {
  async handle(message: any) {
    if (message.payload.oldPin) {
      await kernel().identity.changePin(message.payload.userId, message.payload.oldPin, message.payload.pin, ctxOf(message.payload))
    } else {
      await kernel().identity.setPin(message.payload.userId, message.payload.pin, ctxOf(message.payload))
    }
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.VerifyPinCommand)
export class VerifyPinHandler {
  async handle(message: any) {
    return {valid: await kernel().identity.verifyPin(message.payload.userId, message.payload.pin)}
  }
}

@Hookable()
@CommandHandler(C.CompleteMfaCommand)
export class CompleteMfaHandler {
  async handle(message: any) {
    return kernel().federation.completeMfa(message.payload.mfaToken, message.payload.code, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.UpdateProfileCommand)
export class UpdateProfileHandler {
  async handle(message: any) {
    return kernel().identity.updateProfile(message.payload.userId, message.payload)
  }
}

@Hookable()
@CommandHandler(C.AdminCreateUserCommand)
export class AdminCreateUserHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertPlatformAdmin(auth, message.payload.actorId)
    return auth.identity.adminCreateUser({
      email: message.payload.email,
      username: message.payload.username,
      phone: message.payload.phone,
      password: message.payload.password ?? "",
      temporaryPassword: message.payload.temporaryPassword,
      status: message.payload.status as any,
      tenantId: message.payload.tenantId,
    }, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.AdminSetUserStatusCommand)
export class AdminSetUserStatusHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertPlatformAdmin(auth, message.payload.actorId)
    return auth.identity.adminSetStatus(message.payload.userId, message.payload.status as any, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.AdminDeleteUserCommand)
export class AdminDeleteUserHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertPlatformAdmin(auth, message.payload.actorId)
    await auth.identity.adminDeleteUser(message.payload.userId, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.AdminResetPasswordCommand)
export class AdminResetPasswordHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertPlatformAdmin(auth, message.payload.actorId)
    return auth.identity.adminResetPassword(message.payload.userId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.GetProfileQuery)
export class GetProfileHandler {
  async handle(message: any) {
    return kernel().identity.getProfile(message.payload.userId)
  }
}

@Hookable()
@QueryHandler(C.ListSessionsQuery)
export class ListSessionsHandler {
  async handle(message: any) {
    return kernel().identity.listSessions(message.payload.userId, message.payload.currentSessionId)
  }
}

@Hookable()
@QueryHandler(C.ListUsersQuery)
export class ListUsersHandler {
  async handle(message: any) {
    return kernel().identity.adminListUsers(message.payload)
  }
}

// Organizations -------------------------------------------------------------

@Hookable()
@CommandHandler(C.CreateOrganizationCommand)
export class CreateOrganizationHandler {
  async handle(message: any) {
    return kernel().organizations.create(message.payload.actorId, message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.SwitchOrganizationCommand)
export class SwitchOrganizationHandler {
  async handle(message: any) {
    return kernel().organizations.switchOrganization(message.payload.userId, message.payload.organizationId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.InviteMemberCommand)
export class InviteMemberHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "invitation", "create", ctxOf(message.payload))
    const result = await auth.organizations.invite(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.target,
      message.payload.roleId,
      ctxOf(message.payload),
    )
    return {invitationId: result.invitation.id, expiresAt: result.invitation.expiresAt}
  }
}

@Hookable()
@CommandHandler(C.AcceptInvitationCommand)
export class AcceptInvitationHandler {
  async handle(message: any) {
    return kernel().organizations.acceptInvitation(message.payload.userId, message.payload.token, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.AddMemberCommand)
export class AddMemberHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "member", "create", ctxOf(message.payload))
    return auth.organizations.addMember(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.userId,
      message.payload.roleId,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.RemoveMemberCommand)
export class RemoveMemberHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "member", "delete", ctxOf(message.payload))
    await auth.organizations.removeMember(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.userId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.TransferOwnershipCommand)
export class TransferOwnershipHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "organization", "update", ctxOf(message.payload))
    await auth.organizations.transferOwnership(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.newOwnerId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.CreateApiKeyCommand)
export class CreateApiKeyHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "api-key", "create", ctxOf(message.payload))
    const result = await auth.organizations.createApiKey(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.name,
      {expiresAt: message.payload.expiresAt, type: message.payload.type as any},
      ctxOf(message.payload),
    )
    return {apiKey: result.apiKey, secret: result.secret}
  }
}

@Hookable()
@CommandHandler(C.RevokeApiKeyCommand)
export class RevokeApiKeyHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "api-key", "delete", ctxOf(message.payload))
    await auth.organizations.revokeApiKey(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.apiKeyId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.RotateApiKeyCommand)
export class RotateApiKeyHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "api-key", "update", ctxOf(message.payload))
    return auth.organizations.rotateApiKey(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.apiKeyId,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.SetOrganizationCapabilityCommand)
export class SetOrganizationCapabilityHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "organization", "update", ctxOf(message.payload))
    await auth.organizations.setCapability(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.capabilityId,
      message.payload.state,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@QueryHandler(C.ListOrganizationsQuery)
export class ListOrganizationsHandler {
  async handle(message: any) {
    return kernel().organizations.listForUser(message.payload.userId)
  }
}

@Hookable()
@QueryHandler(C.GetCurrentOrganizationQuery)
export class GetCurrentOrganizationHandler {
  async handle(message: any) {
    return kernel().organizations.current(message.payload.userId, message.payload.organizationId)
  }
}

@Hookable()
@QueryHandler(C.ListMembersQuery)
export class ListMembersHandler {
  async handle(message: any) {
    return kernel().organizations.listMembers(message.payload.organizationId, message.payload)
  }
}

@Hookable()
@QueryHandler(C.ListApiKeysQuery)
export class ListApiKeysHandler {
  async handle(message: any) {
    return kernel().organizations.listApiKeys(message.payload.organizationId)
  }
}

// Access control ------------------------------------------------------------

@Hookable()
@CommandHandler(C.CreateRoleCommand)
export class CreateRoleHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "role", "create", ctxOf(message.payload))
    return auth.accessControl.createRole(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.UpdateRoleCommand)
export class UpdateRoleHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "role", "update", ctxOf(message.payload))
    return auth.accessControl.updateRole(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.roleId,
      message.payload,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.DeleteRoleCommand)
export class DeleteRoleHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "role", "delete", ctxOf(message.payload))
    await auth.accessControl.deleteRole(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.roleId,
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.AssignRoleCommand)
export class AssignRoleHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "role", "update", ctxOf(message.payload))
    return auth.accessControl.assignRole(
      message.payload.userId,
      message.payload.roleId,
      message.payload.organizationId,
      {...ctxOf(message.payload), actorId: message.payload.actorId},
    )
  }
}

@Hookable()
@CommandHandler(C.RevokeRoleCommand)
export class RevokeRoleHandler {
  async handle(message: any) {
    const auth = kernel()
    await assertOrgCan(auth, message.payload.actorId, message.payload.organizationId, "role", "update", ctxOf(message.payload))
    await auth.accessControl.revokeRole(
      message.payload.userId,
      message.payload.roleId,
      message.payload.organizationId,
      {...ctxOf(message.payload), actorId: message.payload.actorId},
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.RegisterModuleCommand)
export class RegisterModuleHandler {
  async handle(message: any) {
    return kernel().accessControl.registerModule(message.payload)
  }
}

@Hookable()
@QueryHandler(C.ListRolesQuery)
export class ListRolesHandler {
  async handle(message: any) {
    return kernel().accessControl.listRoles(message.payload.organizationId ?? null)
  }
}

@Hookable()
@QueryHandler(C.EffectivePermissionsQuery)
export class EffectivePermissionsHandler {
  async handle(message: any) {
    return kernel().accessControl.effectivePermissions(message.payload.userId, message.payload.organizationId ?? null)
  }
}

@Hookable()
@QueryHandler(C.CompareRolesQuery)
export class CompareRolesHandler {
  async handle(message: any) {
    return kernel().accessControl.compareRoles(message.payload.roleA, message.payload.roleB)
  }
}

@Hookable()
@QueryHandler(C.ModuleHierarchyQuery)
export class ModuleHierarchyHandler {
  async handle() {
    return kernel().accessControl.moduleHierarchy()
  }
}

// Preferences ---------------------------------------------------------------

@Hookable()
@CommandHandler(C.SetPreferenceCommand)
export class SetPreferenceHandler {
  async handle(message: any) {
    return kernel().preferences.setUserPreference(
      message.payload.userId,
      message.payload.key,
      message.payload.value,
      {deviceId: message.payload.deviceId, tenantId: message.payload.tenantId},
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.DeletePreferenceCommand)
export class DeletePreferenceHandler {
  async handle(message: any) {
    await kernel().preferences.deletePreference(
      message.payload.userId,
      message.payload.key,
      {deviceId: message.payload.deviceId},
      ctxOf(message.payload),
    )
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.SetOrganizationPreferenceCommand)
export class SetOrganizationPreferenceHandler {
  async handle(message: any) {
    return kernel().preferences.setOrganizationPreference(
      message.payload.actorId,
      message.payload.organizationId,
      message.payload.key,
      message.payload.value,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.SetSettingCommand)
export class SetSettingHandler {
  async handle(message: any) {
    return kernel().preferences.setSetting(
      message.payload.actorId,
      message.payload.organizationId ?? null,
      message.payload,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.SyncPreferencesCommand)
export class SyncPreferencesHandler {
  async handle(message: any) {
    return kernel().preferences.sync(
      message.payload.userId,
      message.payload.entries,
      message.payload.organizationId,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.ImportPreferencesCommand)
export class ImportPreferencesHandler {
  async handle(message: any) {
    return kernel().preferences.import(
      message.payload.userId,
      message.payload.document,
      message.payload.organizationId,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@QueryHandler(C.ListPreferencesQuery)
export class ListPreferencesHandler {
  async handle(message: any) {
    return kernel().preferences.listUserPreferences(
      message.payload.userId,
      message.payload.organizationId,
      message.payload.deviceId,
    )
  }
}

@Hookable()
@QueryHandler(C.ResolveSettingQuery)
export class ResolveSettingHandler {
  async handle(message: any) {
    return kernel().preferences.resolve(message.payload.userId, message.payload.key, {
      deviceId: message.payload.deviceId,
      organizationId: message.payload.organizationId,
      module: message.payload.module,
    })
  }
}

@Hookable()
@QueryHandler(C.ExportPreferencesQuery)
export class ExportPreferencesHandler {
  async handle(message: any) {
    return kernel().preferences.export(message.payload.userId, message.payload.organizationId)
  }
}

// Federation ----------------------------------------------------------------

@Hookable()
@CommandHandler(C.RequestOtpCommand)
export class RequestOtpHandler {
  async handle(message: any) {
    return kernel().federation.requestOtp(message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.VerifyOtpCommand)
export class VerifyOtpHandler {
  async handle(message: any) {
    return kernel().federation.verifyOtp(message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.EnrollTotpCommand)
export class EnrollTotpHandler {
  async handle(message: any) {
    return kernel().federation.enrollTotp(message.payload.userId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.VerifyTotpEnrollmentCommand)
export class VerifyTotpEnrollmentHandler {
  async handle(message: any) {
    return kernel().federation.verifyTotpEnrollment(
      message.payload.userId,
      message.payload.factorId,
      message.payload.code,
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.GenerateRecoveryCodesCommand)
export class GenerateRecoveryCodesHandler {
  async handle(message: any) {
    return kernel().federation.generateRecoveryCodes(message.payload.userId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.RegisterWebAuthnCommand)
export class RegisterWebAuthnHandler {
  async handle(message: any) {
    await kernel().federation.webauthnRegisterVerify(message.payload.userId, message.payload, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.AuthenticateWebAuthnCommand)
export class AuthenticateWebAuthnHandler {
  async handle(message: any) {
    return kernel().federation.webauthnAuthVerify(message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.RegisterOAuthClientCommand)
export class RegisterOAuthClientHandler {
  async handle(message: any) {
    return kernel().federation.registerClient(
      message.payload.actorId,
      {
        name: message.payload.name,
        type: message.payload.type,
        redirectUris: message.payload.redirectUris,
        scopes: message.payload.scopes,
        organizationId: message.payload.organizationId,
      },
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.AuthorizeOAuthCommand)
export class AuthorizeOAuthHandler {
  async handle(message: any) {
    return kernel().federation.authorize(message.payload.userId, {
      clientId: message.payload.clientId,
      redirectUri: message.payload.redirectUri,
      scopes: message.payload.scopes,
      state: message.payload.state,
      codeChallenge: message.payload.codeChallenge,
      codeChallengeMethod: message.payload.codeChallengeMethod,
    })
  }
}

@Hookable()
@CommandHandler(C.GrantOAuthConsentCommand)
export class GrantOAuthConsentHandler {
  async handle(message: any) {
    await kernel().federation.grantConsent(message.payload.userId, message.payload, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@CommandHandler(C.ExchangeOAuthTokenCommand)
export class ExchangeOAuthTokenHandler {
  async handle(message: any) {
    return kernel().federation.token({
      grantType: message.payload.grantType,
      clientId: message.payload.clientId,
      clientSecret: message.payload.clientSecret,
      code: message.payload.code,
      redirectUri: message.payload.redirectUri,
      codeVerifier: message.payload.codeVerifier,
      refreshToken: message.payload.refreshToken,
    })
  }
}

@Hookable()
@CommandHandler(C.RevokeOAuthTokenCommand)
export class RevokeOAuthTokenHandler {
  async handle(message: any) {
    await kernel().federation.revokeOAuthToken(message.payload.token, ctxOf(message.payload))
    return {success: true}
  }
}

@Hookable()
@QueryHandler(C.ListMfaMethodsQuery)
export class ListMfaMethodsHandler {
  async handle(message: any) {
    return kernel().federation.methods(message.payload.userId)
  }
}

@Hookable()
@QueryHandler(C.ListOAuthClientsQuery)
export class ListOAuthClientsHandler {
  async handle(message: any) {
    return kernel().federation.listClients(message.payload.organizationId)
  }
}

@Hookable()
@QueryHandler(C.ListOAuthScopesQuery)
export class ListOAuthScopesHandler {
  async handle() {
    return kernel().federation.listScopes()
  }
}

@Hookable()
@QueryHandler(C.OAuthDiscoveryQuery)
export class OAuthDiscoveryHandler {
  async handle() {
    return kernel().federation.discovery()
  }
}

@Hookable()
@QueryHandler(C.OAuthUserinfoQuery)
export class OAuthUserinfoHandler {
  async handle(message: any) {
    return kernel().federation.userinfo(message.payload.accessToken)
  }
}

// Privacy -------------------------------------------------------------------

@Hookable()
@CommandHandler(C.PublishDocumentCommand)
export class PublishDocumentHandler {
  async handle(message: any) {
    const auth = kernel()
    if (message.payload.tenantId) {
      await assertOrgCan(auth, message.payload.actorId, message.payload.tenantId, "document", "create", ctxOf(message.payload))
    } else {
      await assertPlatformAdmin(auth, message.payload.actorId)
    }
    return auth.privacy.publishDocument(message.payload.actorId, message.payload, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.AcceptConsentCommand)
export class AcceptConsentHandler {
  async handle(message: any) {
    return kernel().privacy.acceptConsent(
      message.payload.userId,
      {documentId: message.payload.documentId, purpose: message.payload.purpose, accepted: true},
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.RevokeConsentCommand)
export class RevokeConsentHandler {
  async handle(message: any) {
    return kernel().privacy.revokeConsent(message.payload.userId, message.payload.purpose, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.RequestExportCommand)
export class RequestExportHandler {
  async handle(message: any) {
    return kernel().privacy.requestExport(
      message.payload.userId,
      {idempotencyKey: message.payload.idempotencyKey},
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.RequestDeletionCommand)
export class RequestDeletionHandler {
  async handle(message: any) {
    return kernel().privacy.requestDeletion(
      message.payload.userId,
      message.payload.reason,
      {idempotencyKey: message.payload.idempotencyKey},
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.CancelPrivacyRequestCommand)
export class CancelPrivacyRequestHandler {
  async handle(message: any) {
    return kernel().privacy.cancelRequest(message.payload.userId, message.payload.requestId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.ExecuteDeletionCommand)
export class ExecuteDeletionHandler {
  async handle(message: any) {
    return kernel().privacy.executeDeletion(
      message.payload.requestId,
      {force: message.payload.force},
      ctxOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.PurgeRetentionCommand)
export class PurgeRetentionHandler {
  async handle(message: any) {
    return kernel().privacy.purgeRetention(ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListDocumentsQuery)
export class ListDocumentsHandler {
  async handle(message: any) {
    return kernel().privacy.currentDocuments(message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListConsentsQuery)
export class ListConsentsHandler {
  async handle(message: any) {
    return kernel().privacy.consentStatus(message.payload.userId, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListPrivacyRequestsQuery)
export class ListPrivacyRequestsHandler {
  async handle(message: any) {
    return kernel().privacy.requests(message.payload.userId)
  }
}

@Hookable()
@QueryHandler(C.GetPrivacyRequestQuery)
export class GetPrivacyRequestHandler {
  async handle(message: any) {
    return kernel().privacy.requestDetail(message.payload.userId, message.payload.requestId)
  }
}

@Hookable()
@QueryHandler(C.AuditEventsQuery)
export class AuditEventsHandler {
  async handle(message: any) {
    return kernel().privacy.auditEvents(message.payload)
  }
}

@Hookable()
@QueryHandler(C.ActivitiesQuery)
export class ActivitiesHandler {
  async handle(message: any) {
    return kernel().privacy.activities(message.payload)
  }
}

@Hookable()
@QueryHandler(C.DownloadExportQuery)
export class DownloadExportHandler {
  async handle(message: any) {
    return kernel().privacy.downloadExport(message.payload.token, ctxOf(message.payload))
  }
}

export const AUTH_CQRS_HANDLERS = [
  SignUpHandler, SignInHandler, RefreshSessionHandler, LogoutHandler,
  RevokeSessionHandler, RevokeAllSessionsHandler, ChangePasswordHandler,
  SetPinHandler, VerifyPinHandler, CompleteMfaHandler, UpdateProfileHandler,
  AdminCreateUserHandler, AdminSetUserStatusHandler, AdminDeleteUserHandler,
  AdminResetPasswordHandler, GetProfileHandler, ListSessionsHandler, ListUsersHandler,
  CreateOrganizationHandler, SwitchOrganizationHandler, InviteMemberHandler,
  AcceptInvitationHandler, AddMemberHandler, RemoveMemberHandler,
  TransferOwnershipHandler, CreateApiKeyHandler, RevokeApiKeyHandler,
  RotateApiKeyHandler, SetOrganizationCapabilityHandler, ListOrganizationsHandler,
  GetCurrentOrganizationHandler, ListMembersHandler, ListApiKeysHandler,
  CreateRoleHandler, UpdateRoleHandler, DeleteRoleHandler, AssignRoleHandler,
  RevokeRoleHandler, RegisterModuleHandler, ListRolesHandler,
  EffectivePermissionsHandler, CompareRolesHandler, ModuleHierarchyHandler,
  SetPreferenceHandler, DeletePreferenceHandler, SetOrganizationPreferenceHandler,
  SetSettingHandler, SyncPreferencesHandler, ImportPreferencesHandler,
  ListPreferencesHandler, ResolveSettingHandler, ExportPreferencesHandler,
  RequestOtpHandler, VerifyOtpHandler, EnrollTotpHandler,
  VerifyTotpEnrollmentHandler, GenerateRecoveryCodesHandler,
  RegisterWebAuthnHandler, AuthenticateWebAuthnHandler,
  RegisterOAuthClientHandler, AuthorizeOAuthHandler, GrantOAuthConsentHandler,
  ExchangeOAuthTokenHandler, RevokeOAuthTokenHandler, ListMfaMethodsHandler,
  ListOAuthClientsHandler, ListOAuthScopesHandler, OAuthDiscoveryHandler,
  OAuthUserinfoHandler, PublishDocumentHandler, AcceptConsentHandler,
  RevokeConsentHandler, RequestExportHandler, RequestDeletionHandler,
  CancelPrivacyRequestHandler, ExecuteDeletionHandler, PurgeRetentionHandler,
  ListDocumentsHandler, ListConsentsHandler, ListPrivacyRequestsHandler,
  GetPrivacyRequestHandler, AuditEventsHandler, ActivitiesHandler, DownloadExportHandler,
] as const
