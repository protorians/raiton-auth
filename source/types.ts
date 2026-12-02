/**
 * Public domain types of @raiton/auth.
 *
 * The package is ORM agnostic: these types are the canonical model consumed by
 * the core, the memory adapter and every generated adapter.
 */

/**
 * Canonical capability names. They are the public, developer-facing contract.
 * The historical numeric codes (001–007) remain accepted as aliases so that
 * existing configurations and manifests keep working.
 */
export const CAPABILITIES = [
  "foundation",
  "identity",
  "organizations",
  "access-control",
  "preferences",
  "federation",
  "privacy",
] as const

export type CapabilityId = (typeof CAPABILITIES)[number]

export const CAPABILITY_CODES = {
  foundation: "001",
  identity: "002",
  organizations: "003",
  "access-control": "004",
  preferences: "005",
  federation: "006",
  privacy: "007",
} as const

export type CapabilityCode = (typeof CAPABILITY_CODES)[CapabilityId]

/** Anything accepted on input: canonical name, legacy code, or alias. */
export type CapabilityInput = CapabilityId | CapabilityCode | string

export interface CapabilityDefinition {
  id: CapabilityId
  code: CapabilityCode
  label: string
  summary: string
  requires: readonly CapabilityId[]
  aliases: readonly string[]
  service: string | null
}

export const CAPABILITY_DEFINITIONS: readonly CapabilityDefinition[] = [
  {
    id: "foundation",
    code: "001",
    label: "Socle et configuration",
    summary: "Noyau, configuration, adaptateur de persistance, plugin Raiton, CQRS, files et événements.",
    requires: [],
    aliases: ["core", "socle", "base"],
    service: "AuthKernel",
  },
  {
    id: "identity",
    code: "002",
    label: "Identité et sessions",
    summary: "Utilisateurs, credentials, mots de passe, PIN, sessions, refresh tokens, appareils et sécurité du compte.",
    requires: ["foundation"],
    aliases: ["auth", "users", "utilisateurs", "sessions"],
    service: "IdentityService",
  },
  {
    id: "organizations",
    code: "003",
    label: "Organisations et multi-tenant",
    summary: "Organisations, hiérarchie, appartenance, invitations, clés API et capacités par tenant.",
    requires: ["foundation", "identity"],
    aliases: ["org", "organisation", "organization", "tenants", "multi-tenant"],
    service: "OrganizationService",
  },
  {
    id: "access-control",
    code: "004",
    label: "Contrôle d'accès (RBAC)",
    summary: "Rôles hiérarchiques, permissions CRUD par domaine, gardes et modules namespacés.",
    requires: ["foundation", "identity", "organizations"],
    aliases: ["rbac", "acl", "roles", "permissions", "access"],
    service: "AccessControlService",
  },
  {
    id: "preferences",
    code: "005",
    label: "Préférences et réglages",
    summary: "Préférences utilisateur et organisation, réglages à portée, synchronisation multi-appareils, export/import.",
    requires: ["foundation", "identity", "organizations"],
    aliases: ["settings", "prefs", "reglages"],
    service: "PreferencesService",
  },
  {
    id: "federation",
    code: "006",
    label: "MFA, OTP et fédération",
    summary: "OTP, TOTP, WebAuthn, codes de récupération, serveur OAuth2/OIDC et fournisseurs d'identité.",
    requires: ["foundation", "identity", "organizations", "access-control"],
    aliases: ["mfa", "otp", "webauthn", "oauth", "oauth2", "oidc"],
    service: "FederationService",
  },
  {
    id: "privacy",
    code: "007",
    label: "Vie privée et audit",
    summary: "Consentements, documents légaux, demandes RGPD, rétention, audit et activité.",
    requires: ["foundation", "identity", "organizations"],
    aliases: ["gdpr", "rgpd", "audit", "consent", "consents"],
    service: "PrivacyService",
  },
] as const

/** Legacy lookup: canonical name → historical numeric code. */
export const CAPABILITY_NAMES: Record<string, CapabilityCode> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, definition.code]),
) as Record<string, CapabilityCode>

/** Legacy lookup: historical numeric code → canonical name. */
export const CAPABILITY_BY_CODE: Record<CapabilityCode, CapabilityId> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.code, definition.id]),
) as Record<CapabilityCode, CapabilityId>

export function capabilityDefinition(id: CapabilityId): CapabilityDefinition {
  return CAPABILITY_DEFINITIONS.find(definition => definition.id === id) as CapabilityDefinition
}

export type TenantMode = "single" | "multi" | "hybrid"
export type TenantIsolation = "row" | "schema" | "database"
export type TenantScope = "SELF" | "GROUP"

export type UserStatus = "active" | "inactive" | "suspended" | "deleted"
export type CredentialType = "password" | "pin" | "access-key"
export type CredentialStatus = "active" | "revoked" | "expired"
export type SessionStatus = "active" | "revoked" | "expired"
export type RefreshStatus = "active" | "consumed" | "revoked"
export type MembershipStatus = "active" | "invited" | "suspended" | "removed"
export type InvitationStatus = "pending" | "accepted" | "revoked" | "expired"
export type ApiKeyStatus = "active" | "revoked" | "expired"
export type RoleStatus = "active" | "disabled"
export type SettingScope = "device" | "user" | "organization" | "module" | "default"
export type OtpChannel = "email" | "sms"
export type MfaFactorType = "totp" | "webauthn" | "recovery" | "otp_email" | "otp_sms"
export type OAuthClientType = "public" | "confidential"
export type PrivacyRequestType = "access" | "export" | "rectification" | "deletion"
export type PrivacyRequestStatus = "pending" | "in_progress" | "completed" | "cancelled" | "failed"
export type ConsentDecision = "accepted" | "revoked"

export interface BaseRecord {
  id: string
  createdAt: string
  updatedAt: string
  deletedAt?: string | null
}

export interface AuthUser extends BaseRecord {
  username?: string | null
  email?: string | null
  emailVerifiedAt?: string | null
  phone?: string | null
  phoneVerifiedAt?: string | null
  status: UserStatus
  businessId?: string | null
  tenantId?: string | null
  lastOrganizationId?: string | null
  profile?: AuthUserProfile | null
  metadata?: Record<string, unknown>
}

export interface AuthUserProfile {
  firstName?: string | null
  lastName?: string | null
  country?: string | null
  city?: string | null
  address?: string | null
  birthDate?: string | null
  gender?: string | null
  avatarUrl?: string | null
  contactPreferences?: Record<string, unknown>
}

export interface AuthUserPhone extends BaseRecord {
  userId: string
  prefix: string
  number: string
  type?: string | null
  isDefault: boolean
  verifiedAt?: string | null
}

export interface AuthCredential extends BaseRecord {
  userId: string
  type: CredentialType
  secretHash: string
  algorithm: string
  status: CredentialStatus
  lastUsedAt?: string | null
}

export interface AuthCredentialHistory extends BaseRecord {
  credentialId: string
  secretHash: string
  algorithm: string
  replacedAt: string
}

export interface AuthDevice extends BaseRecord {
  userId: string
  fingerprintHash: string
  userAgent?: string | null
  lastTokenHash?: string | null
  expiresAt?: string | null
  status: "active" | "revoked"
}

export interface AuthSession extends BaseRecord {
  userId: string
  deviceId?: string | null
  tokenHash: string
  fingerprintHash?: string | null
  network?: string | null
  userAgent?: string | null
  lastSeenAt: string
  expiresAt: string
  status: SessionStatus
  tenantId?: string | null
  oauthClientId?: string | null
}

export interface AuthRefreshToken extends BaseRecord {
  sessionId: string
  tokenHash: string
  familyId: string
  deviceId?: string | null
  expiresAt: string
  consumedAt?: string | null
  replacedById?: string | null
  revokedAt?: string | null
  status: RefreshStatus
}

export interface AuthOrganization extends BaseRecord {
  parentId?: string | null
  rootId?: string | null
  name: string
  description?: string | null
  code?: string | null
  country?: string | null
  logoUrl?: string | null
  ownerId: string
  status: "active" | "suspended" | "deleted"
  capabilities?: Record<string, boolean>
}

export interface AuthOrganizationProfile {
  name: string
  description?: string | null
  code?: string | null
  country?: string | null
  logoUrl?: string | null
  publicSettings?: Record<string, unknown>
}

export interface AuthMembership extends BaseRecord {
  userId: string
  organizationId: string
  isFounder: boolean
  status: MembershipStatus
  quota?: number | null
  joinedAt: string
}

export interface AuthInvitation extends BaseRecord {
  organizationId: string
  inviterId: string
  targetIdentifier: string
  roleId?: string | null
  tokenHash: string
  expiresAt: string
  status: InvitationStatus
  acceptedAt?: string | null
}

export interface AuthApiKey extends BaseRecord {
  organizationId: string
  name: string
  publicId: string
  secretHash: string
  type: "server" | "public"
  expiresAt?: string | null
  status: ApiKeyStatus
  lastUsedAt?: string | null
  createdBy: string
}

export interface AuthOrganizationCapability extends BaseRecord {
  organizationId: string
  capabilityId: string
  state: boolean
  source: "default" | "explicit" | "root"
  expiresAt?: string | null
  rootOnly: boolean
}

export interface PermissionGrant {
  domain: string
  actions: string[]
  scope?: string | null
  origin?: "core" | "module" | string
  prerequisite?: string | null
}

export interface AuthRole extends BaseRecord {
  organizationId?: string | null
  name: string
  color?: string | null
  level: number
  permissions: PermissionGrant[]
  status: RoleStatus
  isSystem: boolean
}

export interface AuthRoleAssignment extends BaseRecord {
  userId: string
  roleId: string
  organizationId: string
  status: "active" | "revoked"
  grantedAt: string
  revokedAt?: string | null
  permissionSnapshot?: PermissionGrant[] | null
}

export interface AuthModule extends BaseRecord {
  name: string
  installationState: "installed" | "absent"
  activationState: "active" | "inactive"
  domains: string[]
  parentId?: string | null
}

export interface AuthAccessDecision extends BaseRecord {
  userId: string
  tenantId?: string | null
  permission: string
  result: boolean
  reason?: string | null
  occurredAt: string
}

export interface AuthUserPreference extends BaseRecord {
  userId: string
  key: string
  value: unknown
  deviceId?: string | null
  tenantId?: string | null
  status: "active" | "deleted"
}

export interface AuthOrganizationPreference extends BaseRecord {
  organizationId: string
  key: string
  value: unknown
  status: "active" | "deleted"
}

export interface SettingDefinition {
  key: string
  label: string
  description?: string
  type: "string" | "number" | "boolean" | "enum" | "array" | "object"
  allowedScopes: SettingScope[]
  defaultValue?: unknown
  validation?: Record<string, unknown>
  isSecret: boolean
}

export interface AuthSetting extends BaseRecord {
  key: string
  scope: SettingScope
  type: SettingDefinition["type"]
  value: unknown
  module?: string | null
  userId?: string | null
  deviceId?: string | null
  organizationId?: string | null
  status: "active" | "deleted"
}

export interface AuthSyncConflict extends BaseRecord {
  key: string
  scope: SettingScope
  version: number
  retainedValue: unknown
  winningDevice?: string | null
  occurredAt: string
}

export interface AuthOtpChallenge extends BaseRecord {
  contactHash: string
  contact?: string | null
  channel: OtpChannel
  codeHash: string
  expiresAt: string
  attempts: number
  status: "pending" | "consumed" | "expired" | "locked"
  consumedAt?: string | null
  purpose?: string | null
}

export interface AuthMfaFactor extends BaseRecord {
  userId: string
  type: MfaFactorType
  secretEncrypted?: string | null
  status: "active" | "disabled" | "pending"
  lastUsedAt?: string | null
  label?: string | null
}

export interface AuthWebAuthnCredential extends BaseRecord {
  userId: string
  credentialId: string
  publicKey: string
  counter: number
  transports?: string[]
  deviceName?: string | null
}

export interface AuthRecoveryCode extends BaseRecord {
  userId: string
  codeHash: string
  usedAt?: string | null
  status: "active" | "used"
}

export interface AuthOAuthClient extends BaseRecord {
  clientId: string
  secretHash?: string | null
  type: OAuthClientType
  name: string
  redirectUris: string[]
  scopes: string[]
  status: "active" | "disabled"
  organizationId?: string | null
}

export interface AuthOAuthScope extends BaseRecord {
  name: string
  label: string
  description?: string | null
  isDefault: boolean
  status: "active" | "disabled"
}

export interface AuthOAuthAuthorizationCode extends BaseRecord {
  codeHash: string
  clientId: string
  userId: string
  redirectUri: string
  pkceChallenge: string
  scopes: string[]
  expiresAt: string
  consumedAt?: string | null
  tenantId?: string | null
}

export interface AuthOAuthToken extends BaseRecord {
  tokenHash: string
  subject: string
  clientId: string
  scopes: string[]
  expiresAt: string
  revokedAt?: string | null
  familyId: string
  metadata?: Record<string, unknown>
}

export interface AuthOAuthConsent extends BaseRecord {
  clientId: string
  userId: string
  redirectUri: string
  scopes: string[]
  status: "active" | "revoked"
}

export interface AuthIdentityProvider extends BaseRecord {
  type: string
  slug: string
  configuration: Record<string, unknown>
  status: "active" | "disabled"
  linkingRules?: Record<string, unknown>
}

export interface AuthLegalDocument extends BaseRecord {
  type: string
  version: string
  language: string
  title: string
  body: string
  effectiveAt: string
  isCurrent: boolean
  hash: string
  tenantId?: string | null
  mandatoryPurposes?: string[]
}

export interface AuthConsent extends BaseRecord {
  userId: string
  documentId: string
  purpose: string
  decision: ConsentDecision
  decidedAt: string
  revokedAt?: string | null
  proofIp?: string | null
  proofDevice?: string | null
  proofUserAgent?: string | null
  tenantId?: string | null
}

export interface AuthPrivacyRequest extends BaseRecord {
  reference: string
  userId: string
  type: PrivacyRequestType
  status: PrivacyRequestStatus
  dueAt: string
  reason?: string | null
  result?: Record<string, unknown> | null
  tenantId?: string | null
  idempotencyKey?: string | null
}

export interface AuthPrivacyRequestEvent extends BaseRecord {
  requestId: string
  type: string
  comment?: string | null
  actorId?: string | null
  occurredAt: string
}

export interface AuthRetentionPolicy extends BaseRecord {
  category: string
  durationDays: number
  legalBasis?: string | null
  status: "active" | "disabled"
  tenantId?: string | null
}

export interface AuthAuditEvent extends BaseRecord {
  type: string
  actorId?: string | null
  tenantId?: string | null
  result: "success" | "failure"
  occurredAt: string
  ip?: string | null
  deviceId?: string | null
  correlationId?: string | null
  metadata?: Record<string, unknown>
  category?: string | null
}

export interface AuthUserActivity extends BaseRecord {
  userId: string
  tenantId?: string | null
  action: string
  module?: string | null
  description?: string | null
  status: "success" | "failure"
  occurredAt: string
  details?: Record<string, unknown>
}

export interface AuthSecurityNotification extends BaseRecord {
  recipientId: string
  type: string
  title: string
  content: string
  channel: "application" | "email" | "sms"
  status: "pending" | "sent" | "failed" | "read"
  sentAt?: string | null
  readAt?: string | null
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export interface PasswordPolicy {
  minLength: number
  maxLength?: number
  requireUppercase: boolean
  requireLowercase: boolean
  requireNumber: boolean
  requireSymbol: boolean
  algorithm: "argon2id" | "bcrypt" | "scrypt"
}

export interface SessionPolicy {
  accessTokenSeconds: number
  refreshTokenSeconds: number
  sessionSeconds: number
  deviceBinding: "none" | "soft" | "strict"
  maxSessionsPerUser?: number
  rotateRefreshTokens: boolean
}

export interface LockoutPolicy {
  maxAttempts: number
  windowSeconds: number
  lockSeconds: number
}

export interface TenantPolicy {
  defaultOrganizationName: string
  allowGroupAccess: boolean
  requireOrganization: boolean
  rootOnlyCapabilities?: string[]
}

export interface NotificationPolicy {
  queue?: string
  fallback: "sync" | "error"
  securityTypes: string[]
}

export interface PersistencePolicy {
  orm?: "prisma" | "drizzle" | "typeorm" | "kysely" | "sequelize" | "generic"
  dialect?: "postgres" | "mysql" | "sqlite"
  directory?: string
  tablePrefix?: string
  strategy?: TenantIsolation
  manifest?: string
}

export interface AuthModuleConfig {
  mode: TenantMode
  capabilities: CapabilityId[]
  isolation: TenantIsolation
  password: PasswordPolicy
  session: SessionPolicy
  lockout: LockoutPolicy
  tenant: TenantPolicy
  notifications: NotificationPolicy
  persistence: PersistencePolicy
  secrets: {
    accessTokenEnv: string
    refreshTokenEnv?: string
    mfaPepperEnv: string
    exportSigningEnv: string
    encryptionKeyEnv?: string
  }
  identifiers: Array<"email" | "username" | "phone">
  businessIds: boolean
  otp: {
    length: number
    ttlSeconds: number
    maxAttempts: number
    resendWindowSeconds: number
    provider?: "email" | "sms" | "both"
  }
  mfa: {
    enabled: boolean
    totpWindow: number
    recoveryCodeCount: number
    challengeSeconds: number
    webauthn: {
      rpName: string
      rpId?: string
      origins: string[]
      requireHttps: boolean
    }
  }
  oauth: {
    enabled: boolean
    issuer: string
    accessTokenSeconds: number
    refreshTokenSeconds: number
    authorizationCodeSeconds: number
    defaultScopes: string[]
  }
  privacy: {
    graceDays: number
    exportTtlSeconds: number
    retention: Array<{category: string; days: number; legalBasis?: string}>
  }
  observability: {
    logLevel: "debug" | "info" | "warn" | "error"
  }
}

export interface AuthModuleConfigInput extends Partial<Omit<AuthModuleConfig, "capabilities" | "password" | "session" | "lockout" | "tenant" | "notifications" | "persistence" | "secrets" | "otp" | "mfa" | "oauth" | "privacy" | "observability">> {
  /** Canonical names are preferred; numeric codes remain accepted as aliases. */
  capabilities?: CapabilityInput[]
  password?: Partial<PasswordPolicy>
  session?: Partial<SessionPolicy>
  lockout?: Partial<LockoutPolicy>
  tenant?: Partial<TenantPolicy>
  notifications?: Partial<NotificationPolicy>
  persistence?: Partial<PersistencePolicy>
  secrets?: Partial<AuthModuleConfig["secrets"]>
  otp?: Partial<AuthModuleConfig["otp"]>
  mfa?: Partial<Omit<AuthModuleConfig["mfa"], "webauthn">> & { webauthn?: Partial<AuthModuleConfig["mfa"]["webauthn"]> }
  oauth?: Partial<AuthModuleConfig["oauth"]>
  privacy?: Partial<AuthModuleConfig["privacy"]>
  observability?: Partial<AuthModuleConfig["observability"]>
}

// ---------------------------------------------------------------------------
// Execution context and views
// ---------------------------------------------------------------------------

export interface BusinessAuthContext {
  principal: {
    id: string
    strategy: string
    sessionId?: string
    roles?: string[]
    scopes?: string[]
    attributes?: Record<string, unknown>
  }
  user: AuthUser
  tenant?: AuthOrganization | null
  membership?: AuthMembership | null
  scope?: TenantScope | null
  capabilities: string[]
  permissions: string[]
}

export interface UserView {
  id: string
  username: string | null
  email: string | null
  emailVerified: boolean
  status: UserStatus
  businessId: string | null
  profile: AuthUserProfile | null
  createdAt: string
}

export interface SessionView {
  id: string
  deviceId: string | null
  network: string | null
  userAgent: string | null
  lastSeenAt: string
  expiresAt: string
  status: SessionStatus
  current: boolean
}

export interface OrganizationView {
  id: string
  name: string
  description: string | null
  code: string | null
  country: string | null
  logoUrl: string | null
  parentId: string | null
  rootId: string | null
  isFounder: boolean
  role: string | null
  lastOrganizationId?: string | null
}

export interface RoleView {
  id: string
  name: string
  color: string | null
  level: number
  permissions: PermissionGrant[]
  status: RoleStatus
  isSystem: boolean
}

export interface SettingResolution {
  key: string
  value: unknown
  source: SettingScope
}

export interface WebAuthnOptions {
  challenge: string
  rp: {name: string; id?: string | null}
  user?: {id: string; name: string; displayName: string}
  pubKeyCredParams?: Array<{type: "public-key"; alg: number}>
  timeout?: number
  attestation?: "none" | "indirect" | "direct" | "enterprise"
  userVerification?: "required" | "preferred" | "discouraged"
}

export interface SignInResult {
  user?: UserView
  accessToken?: string
  refreshToken?: string
  deviceId?: string
  expiresIn?: number
  sessionId?: string
  organizations?: OrganizationView[]
  roles?: string[]
  permissions?: string[]
  mfaRequired?: boolean
  mfaToken?: string
  mfaMethods?: MfaFactorType[]
}

export interface AuditQuery {
  actorId?: string
  tenantId?: string
  type?: string
  from?: string
  to?: string
  limit?: number
  offset?: number
}

export interface ActivityQuery {
  userId?: string
  tenantId?: string
  module?: string
  from?: string
  to?: string
  limit?: number
  offset?: number
}

export interface Page<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

// ---------------------------------------------------------------------------
// Adapter contract
// ---------------------------------------------------------------------------

export interface RepositoryQuery {
  limit?: number
  offset?: number
  orderBy?: string
  order?: "asc" | "desc"
}

export interface Repository<T extends BaseRecord> {
  findById(id: string): Promise<T | null>
  findOne(where: Partial<T>): Promise<T | null>
  findMany(where?: Partial<T>, query?: RepositoryQuery): Promise<T[]>
  count(where?: Partial<T>): Promise<number>
  create(data: Omit<T, "id" | "createdAt" | "updatedAt"> & Partial<Pick<T, "id" | "createdAt" | "updatedAt">>): Promise<T>
  update(id: string, patch: Partial<T>): Promise<T | null>
  delete(id: string): Promise<boolean>
  clear?(): Promise<void>
}

export interface AuthAdapter {
  readonly name: string
  /** Canonical names; generated adapters may still declare legacy numeric codes. */
  readonly capabilities: readonly CapabilityInput[]
  readonly isolation: TenantIsolation
  transaction<T>(work: () => Promise<T>): Promise<T>
  users: Repository<AuthUser>
  phones: Repository<AuthUserPhone>
  credentials: Repository<AuthCredential>
  credentialHistory: Repository<AuthCredentialHistory>
  devices: Repository<AuthDevice>
  sessions: Repository<AuthSession>
  refreshTokens: Repository<AuthRefreshToken>
  organizations: Repository<AuthOrganization>
  memberships: Repository<AuthMembership>
  invitations: Repository<AuthInvitation>
  apiKeys: Repository<AuthApiKey>
  organizationCapabilities: Repository<AuthOrganizationCapability>
  roles: Repository<AuthRole>
  roleAssignments: Repository<AuthRoleAssignment>
  modules: Repository<AuthModule>
  accessDecisions: Repository<AuthAccessDecision>
  userPreferences: Repository<AuthUserPreference>
  organizationPreferences: Repository<AuthOrganizationPreference>
  settings: Repository<AuthSetting>
  syncConflicts: Repository<AuthSyncConflict>
  otpChallenges: Repository<AuthOtpChallenge>
  mfaFactors: Repository<AuthMfaFactor>
  webauthnCredentials: Repository<AuthWebAuthnCredential>
  recoveryCodes: Repository<AuthRecoveryCode>
  oauthClients: Repository<AuthOAuthClient>
  oauthScopes: Repository<AuthOAuthScope>
  oauthCodes: Repository<AuthOAuthAuthorizationCode>
  oauthTokens: Repository<AuthOAuthToken>
  oauthConsents: Repository<AuthOAuthConsent>
  identityProviders: Repository<AuthIdentityProvider>
  legalDocuments: Repository<AuthLegalDocument>
  consents: Repository<AuthConsent>
  privacyRequests: Repository<AuthPrivacyRequest>
  privacyRequestEvents: Repository<AuthPrivacyRequestEvent>
  retentionPolicies: Repository<AuthRetentionPolicy>
  auditEvents: Repository<AuthAuditEvent>
  activities: Repository<AuthUserActivity>
  securityNotifications: Repository<AuthSecurityNotification>
}

export type AuthAdapterFactory = () => AuthAdapter

export interface AuthOperationContext {
  actorId?: string
  tenantId?: string
  ip?: string
  deviceId?: string
  userAgent?: string
  requestId?: string
  idempotencyKey?: string
  correlationId?: string
}

export interface AuditMetadata {
  ip?: string
  deviceId?: string
  userAgent?: string
  requestId?: string
  correlationId?: string
  [key: string]: unknown
}
