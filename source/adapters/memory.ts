import type {
  AuthAdapter,
  AuthAccessDecision,
  AuthApiKey,
  AuthAuditEvent,
  AuthConsent,
  AuthCredential,
  AuthCredentialHistory,
  AuthDevice,
  AuthIdentityProvider,
  AuthInvitation,
  AuthLegalDocument,
  AuthMembership,
  AuthMfaFactor,
  AuthModule,
  AuthOAuthAuthorizationCode,
  AuthOAuthClient,
  AuthOAuthConsent,
  AuthOAuthScope,
  AuthOAuthToken,
  AuthOrganization,
  AuthOrganizationCapability,
  AuthOrganizationPreference,
  AuthOtpChallenge,
  AuthPrivacyRequest,
  AuthPrivacyRequestEvent,
  AuthRecoveryCode,
  AuthRefreshToken,
  AuthRetentionPolicy,
  AuthRole,
  AuthRoleAssignment,
  AuthSecurityNotification,
  AuthSession,
  AuthSetting,
  AuthSyncConflict,
  AuthUser,
  AuthUserActivity,
  AuthUserPhone,
  AuthUserPreference,
  AuthWebAuthnCredential,
  BaseRecord,
  CapabilityId,
  Repository,
  RepositoryQuery,
  TenantIsolation,
} from "../types.ts"

type Data<T extends BaseRecord> = Omit<T, "id" | "createdAt" | "updatedAt"> & Partial<Pick<T, "id" | "createdAt" | "updatedAt">>

function clone<T>(value: T): T {
  if (typeof structuredClone === "function") return structuredClone(value)
  return JSON.parse(JSON.stringify(value))
}

function matches<T extends BaseRecord>(record: T, where?: Partial<T>): boolean {
  if (!where) return true
  for (const [key, expected] of Object.entries(where)) {
    if (expected === undefined) continue
    const actual = (record as any)[key]
    if (expected && typeof expected === "object") {
      if (JSON.stringify(actual) !== JSON.stringify(expected)) return false
    } else if (actual !== expected) {
      return false
    }
  }
  return true
}

function compareRecords<T extends BaseRecord>(left: T, right: T, orderBy?: string): number {
  if (!orderBy) return 0
  const a = (left as any)[orderBy]
  const b = (right as any)[orderBy]
  if (a === b) return 0
  return a > b ? 1 : -1
}

export class MemoryRepository<T extends BaseRecord> implements Repository<T> {
  private readonly records = new Map<string, T>()

  async findById(id: string): Promise<T | null> {
    const record = this.records.get(id)
    return record ? clone(record) : null
  }

  async findOne(where: Partial<T>): Promise<T | null> {
    for (const record of this.records.values()) {
      if (matches(record, where)) return clone(record)
    }
    return null
  }

  async findMany(where?: Partial<T>, query: RepositoryQuery = {}): Promise<T[]> {
    let items = [...this.records.values()].filter(record => matches(record, where))
    if (query.orderBy) {
      const direction = query.order === "desc" ? -1 : 1
      items = items.sort((left, right) => direction * compareRecords(left, right, query.orderBy))
    }
    const offset = Math.max(0, query.offset ?? 0)
    const limit = query.limit === undefined ? items.length : Math.max(0, query.limit)
    return items.slice(offset, offset + limit).map(clone)
  }

  async count(where?: Partial<T>): Promise<number> {
    return [...this.records.values()].filter(record => matches(record, where)).length
  }

  async create(data: Data<T>): Promise<T> {
    const now = new Date().toISOString()
    const record = {
      ...clone(data),
      id: data.id ?? crypto.randomUUID(),
      createdAt: data.createdAt ?? now,
      updatedAt: data.updatedAt ?? now,
    } as T
    this.records.set(record.id, record)
    return clone(record)
  }

  async update(id: string, patch: Partial<T>): Promise<T | null> {
    const current = this.records.get(id)
    if (!current) return null
    const next = {
      ...current,
      ...clone(patch),
      id,
      createdAt: current.createdAt,
      updatedAt: new Date().toISOString(),
    } as T
    this.records.set(id, next)
    return clone(next)
  }

  async delete(id: string): Promise<boolean> {
    return this.records.delete(id)
  }

  async clear(): Promise<void> {
    this.records.clear()
  }

  snapshot(): Map<string, T> {
    return new Map([...this.records].map(([id, record]) => [id, clone(record)]))
  }

  restore(snapshot: Map<string, T>): void {
    this.records.clear()
    for (const [id, record] of snapshot) this.records.set(id, clone(record))
  }
}

/**
 * Dependency-free adapter used for tests, examples and local development.
 *
 * The adapter contract is intentionally storage neutral. Every repository
 * follows the same CRUD semantics so a real ORM adapter can be validated with
 * the exact same contract suite.
 */
export class MemoryAuthAdapter implements AuthAdapter {
  readonly name = "memory"
  readonly capabilities: CapabilityId[] = ["foundation", "identity", "organizations", "access-control", "preferences", "federation", "privacy"]
  readonly isolation: TenantIsolation = "row"

  readonly users = new MemoryRepository<AuthUser>()
  readonly phones = new MemoryRepository<AuthUserPhone>()
  readonly credentials = new MemoryRepository<AuthCredential>()
  readonly credentialHistory = new MemoryRepository<AuthCredentialHistory>()
  readonly devices = new MemoryRepository<AuthDevice>()
  readonly sessions = new MemoryRepository<AuthSession>()
  readonly refreshTokens = new MemoryRepository<AuthRefreshToken>()
  readonly organizations = new MemoryRepository<AuthOrganization>()
  readonly memberships = new MemoryRepository<AuthMembership>()
  readonly invitations = new MemoryRepository<AuthInvitation>()
  readonly apiKeys = new MemoryRepository<AuthApiKey>()
  readonly organizationCapabilities = new MemoryRepository<AuthOrganizationCapability>()
  readonly roles = new MemoryRepository<AuthRole>()
  readonly roleAssignments = new MemoryRepository<AuthRoleAssignment>()
  readonly modules = new MemoryRepository<AuthModule>()
  readonly accessDecisions = new MemoryRepository<AuthAccessDecision>()
  readonly userPreferences = new MemoryRepository<AuthUserPreference>()
  readonly organizationPreferences = new MemoryRepository<AuthOrganizationPreference>()
  readonly settings = new MemoryRepository<AuthSetting>()
  readonly syncConflicts = new MemoryRepository<AuthSyncConflict>()
  readonly otpChallenges = new MemoryRepository<AuthOtpChallenge>()
  readonly mfaFactors = new MemoryRepository<AuthMfaFactor>()
  readonly webauthnCredentials = new MemoryRepository<AuthWebAuthnCredential>()
  readonly recoveryCodes = new MemoryRepository<AuthRecoveryCode>()
  readonly oauthClients = new MemoryRepository<AuthOAuthClient>()
  readonly oauthScopes = new MemoryRepository<AuthOAuthScope>()
  readonly oauthCodes = new MemoryRepository<AuthOAuthAuthorizationCode>()
  readonly oauthTokens = new MemoryRepository<AuthOAuthToken>()
  readonly oauthConsents = new MemoryRepository<AuthOAuthConsent>()
  readonly identityProviders = new MemoryRepository<AuthIdentityProvider>()
  readonly legalDocuments = new MemoryRepository<AuthLegalDocument>()
  readonly consents = new MemoryRepository<AuthConsent>()
  readonly privacyRequests = new MemoryRepository<AuthPrivacyRequest>()
  readonly privacyRequestEvents = new MemoryRepository<AuthPrivacyRequestEvent>()
  readonly retentionPolicies = new MemoryRepository<AuthRetentionPolicy>()
  readonly auditEvents = new MemoryRepository<AuthAuditEvent>()
  readonly activities = new MemoryRepository<AuthUserActivity>()
  readonly securityNotifications = new MemoryRepository<AuthSecurityNotification>()

  private allRepositories(): MemoryRepository<any>[] {
    return [
      this.users, this.phones, this.credentials, this.credentialHistory,
      this.devices, this.sessions, this.refreshTokens, this.organizations,
      this.memberships, this.invitations, this.apiKeys, this.organizationCapabilities,
      this.roles, this.roleAssignments, this.modules, this.accessDecisions,
      this.userPreferences, this.organizationPreferences, this.settings,
      this.syncConflicts, this.otpChallenges, this.mfaFactors,
      this.webauthnCredentials, this.recoveryCodes, this.oauthClients,
      this.oauthScopes, this.oauthCodes, this.oauthTokens, this.oauthConsents,
      this.identityProviders, this.legalDocuments, this.consents,
      this.privacyRequests, this.privacyRequestEvents, this.retentionPolicies,
      this.auditEvents, this.activities, this.securityNotifications,
    ]
  }

  /**
   * Best-effort transaction for development: snapshots every collection and
   * restores it when the unit of work throws. Real adapters use their native
   * transaction; the observable contract is identical.
   */
  async transaction<T>(work: () => Promise<T>): Promise<T> {
    const snapshots = this.allRepositories().map(repository => [repository, repository.snapshot()] as const)
    try {
      return await work()
    } catch (error) {
      for (const [repository, snapshot] of snapshots) repository.restore(snapshot)
      throw error
    }
  }

  async reset(): Promise<void> {
    for (const repository of this.allRepositories()) await repository.clear()
  }
}
