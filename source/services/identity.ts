import type {AuthPrincipal} from "raiton/types"
import type {
  AuthCredential,
  AuthMembership,
  AuthOrganization,
  AuthSession,
  AuthUser,
  BusinessAuthContext,
  SessionView,
  SignInResult,
  UserView,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {validatePassword} from "../config.ts"
import {
  deviceFingerprint,
  hashPin,
  randomCode,
  randomId,
  randomToken,
  sha256,
  signJwt,
  verifyJwt,
} from "../utils/crypto.ts"
import {
  addSeconds,
  assertActive,
  assertCapability,
  identifierHash,
  isExpired,
  iso,
  LoginThrottle,
  normalizeEmail,
  normalizePhone,
  normalizeUsername,
  recordActivity,
  recordAudit,
  type ServiceDependencies,
} from "./support.ts"
import type {AccessControlService} from "./access-control.ts"
import type {OrganizationService} from "./organization.ts"
import type {NotificationService} from "./notifications.ts"
import {AUTH_EVENTS} from "../events.ts"

export interface SignUpInput {
  email?: string
  username?: string
  phone?: string
  password: string
  profile?: Record<string, unknown>
  tenantId?: string
}

export interface SignInInput {
  identifier?: string
  email?: string
  username?: string
  phone?: string
  password: string
  deviceId?: string
  tenantId?: string
}

export interface RequestContext {
  ip?: string
  deviceId?: string
  userAgent?: string
  requestId?: string
  correlationId?: string
  actorId?: string
  origin?: string
}

interface SessionBundle {
  user: AuthUser
  session: AuthSession
  accessToken: string
  refreshToken: string
  expiresIn: number
  organization: AuthOrganization | null
  membership: AuthMembership | null
  roles: string[]
  permissions: string[]
}

export class IdentityService {
  organizations?: OrganizationService
  accessControl?: AccessControlService
  notifications?: NotificationService
  /** Optional Raiton cookie-session store tied to durable business sessions. */
  browserSessionStore?: { revoke(sessionId: string): Promise<void> }

  private readonly loginThrottle: LoginThrottle
  private readonly pinThrottle = new Map<string, {attempts: number; lockedUntil?: number}>()
  private readonly consumedMfa = new Set<string>()

  constructor(private readonly deps: ServiceDependencies) {
    this.loginThrottle = new LoginThrottle(
      deps.config.lockout.maxAttempts,
      deps.config.lockout.windowSeconds * 1000,
      deps.config.lockout.lockSeconds * 1000,
    )
  }

  private get adapter() {
    return this.deps.adapter
  }

  private get config() {
    return this.deps.config
  }

  private secret(): string {
    const name = this.config.secrets.accessTokenEnv
    const value = process.env[name]
    if (!value) throw new AuthError(AUTH_ERRORS.SECRET_MISSING, {env: name})
    return value
  }

  private issuer(): string {
    return this.config.oauth.issuer
  }

  view(user: AuthUser): UserView {
    return {
      id: user.id,
      username: user.username ?? null,
      email: user.email ?? null,
      emailVerified: Boolean(user.emailVerifiedAt),
      status: user.status,
      businessId: user.businessId ?? null,
      profile: user.profile ?? null,
      createdAt: user.createdAt,
    }
  }

  private normalizeIdentifier(input: SignInInput | SignUpInput): string {
    if ("identifier" in input && input.identifier) {
      return input.identifier.trim()
    }
    if (input.email) return normalizeEmail(input.email)
    if (input.username) return normalizeUsername(input.username)
    if (input.phone) return normalizePhone(input.phone)
    throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
  }

  private async findByIdentifier(identifier: string, tenantId?: string | null): Promise<AuthUser | null> {
    const normalized = identifier.trim()
    const email = normalizeEmail(normalized)
    const username = normalizeUsername(normalized)
    const phone = normalizePhone(normalized)
    const users = await this.adapter.users.findMany()
    return users.find(user => {
      if (tenantId !== undefined && (user.tenantId ?? null) !== (tenantId ?? null)) return false
      if (user.email && normalizeEmail(user.email) === email) return true
      if (user.username && normalizeUsername(user.username) === username) return true
      if (user.phone && normalizePhone(user.phone) === phone) return true
      return false
    }) ?? null
  }

  private async assertIdentifierAvailable(input: SignUpInput, tenantId: string | null): Promise<void> {
    const candidates = [
      input.email ? normalizeEmail(input.email) : null,
      input.username ? normalizeUsername(input.username) : null,
      input.phone ? normalizePhone(input.phone) : null,
    ].filter((value): value is string => Boolean(value))
    if (!candidates.length) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
        field: "identifiers",
        hint: "At least one identifier (email, username or phone) is required.",
      })
    }
    const users = await this.adapter.users.findMany()
    for (const user of users) {
      if ((user.tenantId ?? null) !== tenantId) continue
      const existing = [user.email, user.username, user.phone]
        .filter((value): value is string => Boolean(value))
        .map(value => normalizeEmail(value))
      if (candidates.some(candidate => existing.includes(normalizeEmail(candidate)))) {
        throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT)
      }
    }
  }

  async signUp(input: SignUpInput, ctx: RequestContext = {}): Promise<UserView> {
    await assertCapability(this.deps, "identity")
    if (!input.password) throw new AuthError(AUTH_ERRORS.PASSWORD_WEAK)
    validatePassword(input.password, this.config)
    const tenantId = input.tenantId ?? null

    return this.adapter.transaction(async () => {
      await this.assertIdentifierAvailable(input, tenantId)
      const hash = await this.deps.hasher.hash(input.password)
      const now = this.deps.now()
      const user = await this.adapter.users.create({
        email: input.email ? normalizeEmail(input.email) : null,
        username: input.username ? normalizeUsername(input.username) : null,
        phone: input.phone ? normalizePhone(input.phone) : null,
        status: "active",
        businessId: this.config.businessIds ? `BIZ-${now.toString(36).toUpperCase()}` : null,
        tenantId,
        lastOrganizationId: null,
        profile: (input.profile as any) ?? null,
      })
      await this.adapter.credentials.create({
        userId: user.id,
        type: "password",
        secretHash: hash,
        algorithm: this.config.password.algorithm,
        status: "active",
        lastUsedAt: iso(now),
      })

      if (this.config.mode === "multi" && this.organizations) {
        const organization = await this.organizations.createForUser(user, ctx)
        await this.adapter.users.update(user.id, {lastOrganizationId: organization.id})
        user.lastOrganizationId = organization.id
      }

      await recordAudit(this.deps, {
        type: "auth.user.created",
        actorId: user.id,
        tenantId,
        metadata: {identifier: input.email ?? input.username ?? input.phone},
      }, ctx)
      await recordActivity(this.deps, {
        userId: user.id,
        tenantId,
        action: "user.created",
        module: "identity",
        description: "Création de compte",
      })
      await this.deps.events.publish(AUTH_EVENTS.AuthUserCreated, {
        userId: user.id,
        identifier: input.email ?? input.username ?? input.phone,
      }, {actorId: user.id, tenantId, correlationId: ctx.requestId})

      return this.view(user)
    })
  }

  private async passwordCredential(userId: string): Promise<AuthCredential | null> {
    return this.adapter.credentials.findOne({userId, type: "password", status: "active"})
  }

  private async authenticateCredentials(
    input: SignInInput,
    ctx: RequestContext,
    openSession: boolean,
  ): Promise<{ user: AuthUser; bundle?: SessionBundle; principal?: AuthPrincipal }> {
    const identifier = this.normalizeIdentifier(input)
    const key = identifierHash(identifier)
    try {
      this.loginThrottle.check(key)
    } catch (error) {
      await recordAudit(this.deps, {
        type: "auth.sign-in.failed",
        result: "failure",
        metadata: {reason: "locked"},
      }, ctx)
      throw error
    }

    const user = await this.findByIdentifier(identifier, input.tenantId)
    if (!user) {
      const state = this.loginThrottle.failure(key)
      await recordAudit(this.deps, {
        type: "auth.sign-in.failed",
        result: "failure",
        metadata: {reason: "unknown", identifierHash: key},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthSignInFailed, {
        identifierHash: key,
        reason: "invalid",
        strategy: "local",
      }, {correlationId: ctx.requestId})
      if (state.locked) throw new AuthError(AUTH_ERRORS.ACCOUNT_LOCKED)
      throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    }

    if (user.deletedAt || user.status === "deleted") throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    if (user.status !== "active") {
      await recordAudit(this.deps, {
        type: "auth.sign-in.failed",
        actorId: user.id,
        result: "failure",
        metadata: {reason: "status", status: user.status},
      }, ctx)
      throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)
    }

    const credential = await this.passwordCredential(user.id)
    const valid = credential ? await this.deps.hasher.verify(input.password, credential.secretHash) : false
    if (!credential || !valid) {
      const state = this.loginThrottle.failure(key)
      await recordAudit(this.deps, {
        type: "auth.sign-in.failed",
        actorId: user.id,
        result: "failure",
        metadata: {reason: "password"},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthSignInFailed, {
        identifierHash: key,
        reason: "invalid",
        strategy: "local",
      }, {actorId: user.id, correlationId: ctx.requestId})
      if (state.locked) {
        await this.deps.events.publish(AUTH_EVENTS.AuthAccountLocked, {
          userId: user.id,
          identifierHash: key,
          until: addSeconds(this.deps.now(), this.config.lockout.lockSeconds),
        }, {actorId: user.id})
        await this.notifications?.security(user, "account.locked", ctx)
        throw new AuthError(AUTH_ERRORS.ACCOUNT_LOCKED)
      }
      throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    }

    this.loginThrottle.success(key)
    await this.adapter.credentials.update(credential.id, {lastUsedAt: iso(this.deps.now())})

    if (!openSession) {
      const roles = await this.accessControl?.roleNames(user.id, user.lastOrganizationId ?? null) ?? []
      return {
        user,
        principal: {
          id: user.id,
          strategy: "local",
          attributes: {email: user.email, username: user.username},
          roles,
          scopes: await this.accessControl?.permissionKeys(user.id, user.lastOrganizationId ?? null) ?? [],
        },
      }
    }

    const bundle = await this.openSession(user, ctx)
    return {user, bundle}
  }

  async signIn(input: SignInInput, ctx: RequestContext = {}): Promise<SignInResult> {
    await assertCapability(this.deps, "identity")
    const { user, bundle } = await this.authenticateCredentials(input, ctx, false)
    if (!bundle) {
      const factors = this.config.mfa.enabled ? await this.activeMfaFactors(user.id) : []
      if (factors.length) {
        const token = signJwt({
          sub: user.id,
          type: "mfa",
          jti: randomId(),
          methods: factors.map(factor => factor.type),
        } as any, this.secret(), {
          expiresIn: this.config.mfa.challengeSeconds,
          issuer: this.issuer(),
          audience: "raiton-auth:mfa",
        })
        await recordAudit(this.deps, {
          type: "auth.mfa.challenge",
          actorId: user.id,
          metadata: {methods: factors.map(factor => factor.type)},
        }, ctx)
        return {
          mfaRequired: true,
          mfaToken: token,
          mfaMethods: factors.map(factor => factor.type),
        }
      }
      const sessionBundle = await this.openSession(user, ctx)
      return this.signInResult(sessionBundle, ctx)
    }
    return this.signInResult(bundle, ctx)
  }

  private async activeMfaFactors(userId: string) {
    return this.adapter.mfaFactors.findMany({userId, status: "active"})
  }

  private async resolveTenant(user: AuthUser): Promise<{organization: AuthOrganization | null; membership: AuthMembership | null}> {
    if (!this.organizations || this.config.mode === "single") {
      return {organization: null, membership: null}
    }
    const memberships = await this.adapter.memberships.findMany({userId: user.id, status: "active"})
    if (!memberships.length) {
      if (this.config.mode === "multi") throw new AuthError(AUTH_ERRORS.TENANT_REQUIRED)
      return {organization: null, membership: null}
    }
    const preferred = memberships.find(item => item.organizationId === user.lastOrganizationId)
    const membership = preferred ?? memberships[0]
    const organization = await this.adapter.organizations.findById(membership.organizationId)
    if (!organization || organization.deletedAt || organization.status !== "active") {
      if (this.config.mode === "multi") throw new AuthError(AUTH_ERRORS.TENANT_REQUIRED)
      return {organization: null, membership: null}
    }
    return {organization, membership}
  }

  async openSessionForUser(userId: string, ctx: RequestContext = {}, strategy = "local"): Promise<SignInResult> {
    const user = await this.adapter.users.findById(userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    assertActive(user)
    if (user.status !== "active") throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)
    const bundle = await this.openSession(user, ctx, strategy)
    return this.signInResult(bundle, ctx)
  }

  private async openSession(user: AuthUser, ctx: RequestContext, strategy = "local"): Promise<SessionBundle> {
    const now = this.deps.now()
    const {organization, membership} = await this.resolveTenant(user)
    const tenantId = organization?.id ?? null
    const fingerprint = deviceFingerprint(ctx.userAgent, ctx.deviceId)
    let deviceId = ctx.deviceId ?? null
    if (deviceId) {
      const existing = await this.adapter.devices.findOne({userId: user.id, fingerprintHash: fingerprint})
      if (existing) {
        deviceId = existing.id
        await this.adapter.devices.update(existing.id, {userAgent: ctx.userAgent ?? null, status: "active"})
      } else {
        const device = await this.adapter.devices.create({
          userId: user.id,
          fingerprintHash: fingerprint,
          userAgent: ctx.userAgent ?? null,
          status: "active",
          expiresAt: addSeconds(now, this.config.session.sessionSeconds),
        })
        deviceId = device.id
        await this.notifications?.security(user, "device.new", ctx)
      }
    }

    const sessions = await this.adapter.sessions.count({userId: user.id, status: "active"})
    if (this.config.session.maxSessionsPerUser && sessions >= this.config.session.maxSessionsPerUser) {
      const oldest = (await this.adapter.sessions.findMany(
        {userId: user.id, status: "active"},
        {orderBy: "lastSeenAt", order: "asc", limit: 1},
      ))[0]
      if (oldest) await this.revokeSessionById(oldest.id, user.id, "session-limit", ctx)
    }

    const session = await this.adapter.sessions.create({
      userId: user.id,
      deviceId,
      tokenHash: "",
      fingerprintHash: fingerprint,
      network: ctx.ip ?? null,
      userAgent: ctx.userAgent ?? null,
      lastSeenAt: iso(now),
      expiresAt: addSeconds(now, this.config.session.sessionSeconds),
      status: "active",
      tenantId,
      oauthClientId: null,
    })

    const roles = await this.accessControl?.roleNames(user.id, tenantId) ?? []
    const permissions = await this.accessControl?.permissionKeys(user.id, tenantId) ?? []
    const accessToken = signJwt({
      sub: user.id,
      sid: session.id,
      tid: tenantId ?? undefined,
      roles,
      scopes: permissions,
      type: "access",
      jti: randomId(),
    }, this.secret(), {
      expiresIn: this.config.session.accessTokenSeconds,
      issuer: this.issuer(),
      audience: "raiton-auth",
    })
    const refreshToken = randomToken(48)
    const familyId = randomId()
    const updatedSession = await this.adapter.sessions.update(session.id, {tokenHash: sha256(accessToken)}) ?? session
    await this.adapter.refreshTokens.create({
      sessionId: session.id,
      tokenHash: sha256(refreshToken),
      familyId,
      deviceId,
      expiresAt: addSeconds(now, this.config.session.refreshTokenSeconds),
      status: "active",
      consumedAt: null,
      revokedAt: null,
      replacedById: null,
    })

    await recordAudit(this.deps, {
      type: "auth.session.opened",
      actorId: user.id,
      tenantId,
      metadata: {sessionId: session.id, strategy},
    }, ctx)
    await recordActivity(this.deps, {
      userId: user.id,
      tenantId,
      action: "session.opened",
      module: "identity",
      description: "Connexion réussie",
      details: {deviceId},
    })
    await this.deps.events.publish(AUTH_EVENTS.AuthSignInSucceeded, {
      userId: user.id,
      sessionId: session.id,
      strategy,
    }, {actorId: user.id, tenantId, correlationId: ctx.requestId})
    await this.deps.events.publish(AUTH_EVENTS.AuthSessionOpened, {
      userId: user.id,
      sessionId: session.id,
      deviceId: deviceId ?? undefined,
    }, {actorId: user.id, tenantId, correlationId: ctx.requestId})

    return {
      user,
      session: updatedSession,
      accessToken,
      refreshToken,
      expiresIn: this.config.session.accessTokenSeconds,
      organization,
      membership,
      roles,
      permissions,
    }
  }

  private async signInResult(bundle: SessionBundle, ctx: RequestContext): Promise<SignInResult> {
    const organizations = this.organizations
      ? await this.organizations.listForUser(bundle.user.id)
      : []
    const selected = bundle.organization
      ?? (bundle.user.lastOrganizationId
        ? await this.adapter.organizations.findById(bundle.user.lastOrganizationId).catch(() => null)
        : null)
    if (selected && (bundle.user.lastOrganizationId !== selected.id)) {
      await this.adapter.users.update(bundle.user.id, {lastOrganizationId: selected.id})
    }
    return {
      user: this.view(bundle.user),
      accessToken: bundle.accessToken,
      refreshToken: bundle.refreshToken,
      deviceId: bundle.session.deviceId ?? undefined,
      expiresIn: bundle.expiresIn,
      sessionId: bundle.session.id,
      organizations,
      roles: bundle.roles,
      permissions: bundle.permissions,
    }
  }

  async verifyLocal(payload: {username?: string; email?: string; identifier?: string; password: string}, ctx: RequestContext = {}): Promise<AuthPrincipal> {
    const { principal } = await this.authenticateCredentials({
      identifier: payload.identifier ?? payload.email ?? payload.username,
      password: payload.password,
    }, ctx, false)
    if (!principal) throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    return principal
  }

  async refresh(refreshToken: string, ctx: RequestContext = {}): Promise<SignInResult> {
    await assertCapability(this.deps, "identity")
    const hash = sha256(refreshToken)
    const token = await this.adapter.refreshTokens.findOne({tokenHash: hash})
    if (!token) throw new AuthError(AUTH_ERRORS.REFRESH_INVALID)
    if (token.status === "consumed" || token.consumedAt) {
      await this.revokeFamily(token.familyId, ctx)
      throw new AuthError(AUTH_ERRORS.REFRESH_REUSED)
    }
    if (token.status === "revoked" || token.revokedAt) throw new AuthError(AUTH_ERRORS.REFRESH_INVALID)
    if (isExpired(token.expiresAt, this.deps.now())) throw new AuthError(AUTH_ERRORS.SESSION_EXPIRED)

    const session = await this.adapter.sessions.findById(token.sessionId)
    if (!session || session.status !== "active" || isExpired(session.expiresAt, this.deps.now())) {
      throw new AuthError(AUTH_ERRORS.SESSION_REVOKED)
    }
    const user = await this.adapter.users.findById(session.userId)
    if (!user || user.deletedAt || user.status !== "active") throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)

    if (this.config.session.deviceBinding === "strict") {
      const current = deviceFingerprint(ctx.userAgent, ctx.deviceId)
      if (session.fingerprintHash && current && session.fingerprintHash !== current) {
        await this.revokeSessionById(session.id, user.id, "device-mismatch", ctx)
        throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
      }
    }

    return this.adapter.transaction(async () => {
      const now = this.deps.now()
      const newRefresh = randomToken(48)
      const roles = await this.accessControl?.roleNames(user.id, session.tenantId ?? null) ?? []
      const permissions = await this.accessControl?.permissionKeys(user.id, session.tenantId ?? null) ?? []
      const accessToken = signJwt({
        sub: user.id,
        sid: session.id,
        tid: session.tenantId ?? undefined,
        roles,
        scopes: permissions,
        type: "access",
        jti: randomId(),
      }, this.secret(), {
        expiresIn: this.config.session.accessTokenSeconds,
        issuer: this.issuer(),
        audience: "raiton-auth",
      })
      const replacement = await this.adapter.refreshTokens.create({
        sessionId: session.id,
        tokenHash: sha256(newRefresh),
        familyId: token.familyId,
        deviceId: token.deviceId ?? null,
        expiresAt: addSeconds(now, this.config.session.refreshTokenSeconds),
        status: "active",
        consumedAt: null,
        revokedAt: null,
        replacedById: null,
      })
      await this.adapter.refreshTokens.update(token.id, {
        status: "consumed",
        consumedAt: iso(now),
        replacedById: replacement.id,
      })
      await this.adapter.sessions.update(session.id, {
        tokenHash: sha256(accessToken),
        lastSeenAt: iso(now),
        expiresAt: addSeconds(now, this.config.session.sessionSeconds),
      })
      await recordAudit(this.deps, {
        type: "auth.session.refreshed",
        actorId: user.id,
        tenantId: session.tenantId,
        metadata: {sessionId: session.id},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthSessionRefreshed, {
        userId: user.id,
        sessionId: session.id,
      }, {actorId: user.id, tenantId: session.tenantId  ?? undefined, correlationId: ctx.requestId})
      return {
        user: this.view(user),
        accessToken,
        refreshToken: newRefresh,
        deviceId: session.deviceId ?? undefined,
        expiresIn: this.config.session.accessTokenSeconds,
        sessionId: session.id,
        organizations: this.organizations ? await this.organizations.listForUser(user.id) : [],
        roles,
        permissions,
      }
    })
  }

  private async revokeFamily(familyId: string, ctx: RequestContext): Promise<void> {
    const family = await this.adapter.refreshTokens.findMany({familyId})
    for (const token of family) {
      if (token.status === "active") {
        await this.adapter.refreshTokens.update(token.id, {status: "revoked", revokedAt: iso(this.deps.now())})
      }
    }
    const sessionIds = [...new Set(family.map(token => token.sessionId))]
    for (const sessionId of sessionIds) {
      const session = await this.adapter.sessions.findById(sessionId)
      if (session) await this.revokeSessionById(session.id, session.userId, "refresh-reuse", ctx)
    }
  }

  async logout(sessionId: string, ctx: RequestContext = {}): Promise<void> {
    const session = await this.adapter.sessions.findById(sessionId)
    if (!session) throw new AuthError(AUTH_ERRORS.SESSION_MISSING)
    await this.revokeSessionById(session.id, session.userId, "logout", ctx)
  }

  async revokeSession(userId: string, sessionId: string, ctx: RequestContext = {}): Promise<void> {
    const session = await this.adapter.sessions.findById(sessionId)
    if (!session || session.userId !== userId) throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
    await this.revokeSessionById(session.id, userId, "revoked", ctx)
  }

  private async revokeSessionById(sessionId: string, userId: string, reason: string, ctx: RequestContext): Promise<void> {
    const session = await this.adapter.sessions.findById(sessionId)
    if (!session) return
    await this.adapter.sessions.update(session.id, {status: "revoked"})
    await this.browserSessionStore?.revoke(session.id)
    const tokens = await this.adapter.refreshTokens.findMany({sessionId: session.id})
    for (const token of tokens) {
      if (token.status === "active") {
        await this.adapter.refreshTokens.update(token.id, {status: "revoked", revokedAt: iso(this.deps.now())})
      }
    }
    await recordAudit(this.deps, {
      type: "auth.session.revoked",
      actorId: userId,
      tenantId: session.tenantId,
      metadata: {sessionId, reason},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthSessionRevoked, {
      userId,
      sessionId,
      reason,
    }, {actorId: userId, tenantId: session.tenantId ?? undefined, correlationId: ctx.requestId})
  }

  async revokeAllSessions(userId: string, exceptSessionId?: string, ctx: RequestContext = {}): Promise<void> {
    const sessions = await this.adapter.sessions.findMany({userId, status: "active"})
    for (const session of sessions) {
      if (exceptSessionId && session.id === exceptSessionId) continue
      await this.revokeSessionById(session.id, userId, "revoke-all", ctx)
    }
  }

  async listSessions(userId: string, currentSessionId?: string | null): Promise<SessionView[]> {
    const sessions = await this.adapter.sessions.findMany(
      {userId, status: "active"},
      {orderBy: "lastSeenAt", order: "desc"},
    )
    return sessions.map(session => ({
      id: session.id,
      deviceId: session.deviceId ?? null,
      network: session.network ?? null,
      userAgent: session.userAgent ?? null,
      lastSeenAt: session.lastSeenAt,
      expiresAt: session.expiresAt,
      status: session.status,
      current: session.id === currentSessionId,
    }))
  }

  async getProfile(userId: string): Promise<UserView> {
    const user = await this.adapter.users.findById(userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    return this.view(user)
  }

  async updateProfile(userId: string, patch: { profile?: Record<string, unknown>; email?: string; username?: string; phone?: string }): Promise<UserView> {
    const user = await this.adapter.users.findById(userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    if (patch.email && patch.email !== user.email) {
      const existing = await this.adapter.users.findOne({email: normalizeEmail(patch.email)})
      if (existing && existing.id !== userId) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT)
    }
    const updated = await this.adapter.users.update(userId, {
      ...(patch.email ? {email: normalizeEmail(patch.email), emailVerifiedAt: null} : {}),
      ...(patch.username ? {username: normalizeUsername(patch.username)} : {}),
      ...(patch.phone ? {phone: normalizePhone(patch.phone), phoneVerifiedAt: null} : {}),
      ...(patch.profile ? {profile: {...(user.profile ?? {}), ...patch.profile}} : {}),
    })
    return this.view(updated!)
  }

  async changePassword(userId: string, oldPassword: string, newPassword: string, currentSessionId?: string, ctx: RequestContext = {}): Promise<void> {
    const credential = await this.passwordCredential(userId)
    if (!credential || !(await this.deps.hasher.verify(oldPassword, credential.secretHash))) {
      throw new AuthError(AUTH_ERRORS.OLD_PASSWORD_INVALID)
    }
    validatePassword(newPassword, this.config)
    const hash = await this.deps.hasher.hash(newPassword)
    await this.adapter.transaction(async () => {
      await this.adapter.credentialHistory.create({
        credentialId: credential.id,
        secretHash: credential.secretHash,
        algorithm: credential.algorithm,
        replacedAt: iso(this.deps.now()),
      })
      await this.adapter.credentials.update(credential.id, {
        secretHash: hash,
        algorithm: this.config.password.algorithm,
        status: "active",
      })
      await this.revokeAllSessions(userId, currentSessionId, ctx)
      const user = await this.adapter.users.findById(userId)
      if (user) await this.notifications?.security(user, "password.changed", ctx)
      await recordAudit(this.deps, {type: "auth.password.changed", actorId: userId}, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthPasswordChanged, {userId}, {actorId: userId, correlationId: ctx.requestId})
    })
  }

  private pinCredential(userId: string): Promise<AuthCredential | null> {
    return this.adapter.credentials.findOne({userId, type: "pin", status: "active"})
  }

  async setPin(userId: string, pin: string, ctx: RequestContext = {}): Promise<void> {
    if (!/^\d{4,12}$/.test(pin) || /^(\d)\1+$/.test(pin)) {
      throw new AuthError(AUTH_ERRORS.PIN_INVALID, {hint: "Le PIN doit contenir 4 à 12 chiffres non triviaux."})
    }
    const existing = await this.pinCredential(userId)
    const hash = await this.deps.hasher.hash(pin)
    if (existing) {
      await this.adapter.credentials.update(existing.id, {secretHash: hash, algorithm: this.config.password.algorithm})
    } else {
      await this.adapter.credentials.create({
        userId,
        type: "pin",
        secretHash: hash,
        algorithm: this.config.password.algorithm,
        status: "active",
      })
    }
    await recordAudit(this.deps, {type: "auth.pin.changed", actorId: userId}, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthPinChanged, {userId}, {actorId: userId, correlationId: ctx.requestId})
    const user = await this.adapter.users.findById(userId)
    if (user) await this.notifications?.security(user, "pin.changed", ctx)
  }

  async pinStatus(userId: string): Promise<{enabled: boolean; lockedUntil: string | null}> {
    const entry = this.pinThrottle.get(userId)
    return {
      enabled: Boolean(await this.pinCredential(userId)),
      lockedUntil: entry?.lockedUntil ? iso(entry.lockedUntil) : null,
    }
  }

  async verifyPin(userId: string, pin: string): Promise<boolean> {
    const entry = this.pinThrottle.get(userId)
    if (entry?.lockedUntil && entry.lockedUntil > this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.PIN_LOCKED, {retryAfterSeconds: Math.ceil((entry.lockedUntil - this.deps.now()) / 1000)})
    }
    const credential = await this.pinCredential(userId)
    if (!credential || !(await this.deps.hasher.verify(pin, credential.secretHash))) {
      const next = {attempts: (entry?.attempts ?? 0) + 1, lockedUntil: entry?.lockedUntil}
      if (next.attempts >= 5) {
        next.lockedUntil = this.deps.now() + 15 * 60 * 1000
        this.pinThrottle.set(userId, next)
        throw new AuthError(AUTH_ERRORS.PIN_LOCKED, {retryAfterSeconds: 900})
      }
      this.pinThrottle.set(userId, next)
      throw new AuthError(AUTH_ERRORS.PIN_INVALID)
    }
    this.pinThrottle.delete(userId)
    return true
  }

  async changePin(userId: string, oldPin: string, newPin: string, ctx: RequestContext = {}): Promise<void> {
    await this.verifyPin(userId, oldPin)
    await this.setPin(userId, newPin, ctx)
  }

  async verifyAccessToken(token: string, ctx: RequestContext = {}): Promise<AuthPrincipal> {
    let claims: any
    try {
      claims = verifyJwt(token, this.secret(), {
        issuer: this.issuer(),
        audience: "raiton-auth",
        clockToleranceSec: 5,
      })
    } catch {
      throw new AuthError(AUTH_ERRORS.SESSION_EXPIRED)
    }
    if (claims.type !== "access" || !claims.sid) throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
    const session = await this.adapter.sessions.findById(String(claims.sid))
    if (!session || session.status !== "active") throw new AuthError(AUTH_ERRORS.SESSION_REVOKED)
    if (isExpired(session.expiresAt, this.deps.now())) throw new AuthError(AUTH_ERRORS.SESSION_EXPIRED)
    if (session.tokenHash && session.tokenHash !== sha256(token)) throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
    if (this.config.session.deviceBinding === "strict") {
      const current = deviceFingerprint(ctx.userAgent, ctx.deviceId)
      if (session.fingerprintHash && current && session.fingerprintHash !== current) {
        throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
      }
    }
    const user = await this.adapter.users.findById(session.userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    if (user.status !== "active") throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)
    if (session.tenantId && this.organizations) {
      const membership = await this.adapter.memberships.findOne({
        userId: user.id,
        organizationId: session.tenantId,
        status: "active",
      })
      if (!membership) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    }
    const roles = await this.accessControl?.roleNames(user.id, session.tenantId ?? null) ?? claims.roles ?? []
    const scopes = await this.accessControl?.permissionKeys(user.id, session.tenantId ?? null) ?? claims.scopes ?? []
    await this.adapter.sessions.update(session.id, {lastSeenAt: iso(this.deps.now())})
    return {
      id: user.id,
      strategy: "jwt",
      attributes: {
        email: user.email,
        username: user.username,
        tenantId: session.tenantId ?? undefined,
      },
      roles,
      scopes,
      sessionId: session.id,
    }
  }

  async verifyApiKey(token: string, ctx: RequestContext = {}): Promise<AuthPrincipal> {
    const [publicId] = token.split(".")
    if (!publicId) throw new AuthError(AUTH_ERRORS.API_KEY_INVALID)
    const key = await this.adapter.apiKeys.findOne({publicId})
    if (!key || key.status !== "active") throw new AuthError(AUTH_ERRORS.API_KEY_INVALID)
    if (key.expiresAt && isExpired(key.expiresAt, this.deps.now())) throw new AuthError(AUTH_ERRORS.API_KEY_EXPIRED)
    const supplied = sha256(token)
    if (supplied !== key.secretHash) throw new AuthError(AUTH_ERRORS.API_KEY_INVALID)
    const organization = await this.adapter.organizations.findById(key.organizationId)
    if (!organization || organization.deletedAt || organization.status !== "active") {
      throw new AuthError(AUTH_ERRORS.API_KEY_EXPIRED)
    }
    await this.adapter.apiKeys.update(key.id, {lastUsedAt: iso(this.deps.now())})
    return {
      id: `api-key:${key.publicId}`,
      strategy: "api-key",
      attributes: {
        organizationId: key.organizationId,
        apiKeyId: key.id,
        name: key.name,
        kind: "api-key",
      },
      roles: [],
      scopes: [],
    }
  }

  async contextFor(userId: string, tenantId?: string | null, principal?: AuthPrincipal): Promise<BusinessAuthContext> {
    const user = await this.adapter.users.findById(userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    let organization: AuthOrganization | null = null
    let membership: AuthMembership | null = null
    if (tenantId) {
      organization = await this.adapter.organizations.findById(tenantId)
      membership = await this.adapter.memberships.findOne({userId, organizationId: tenantId, status: "active"})
    }
    const roles = await this.accessControl?.roleNames(userId, tenantId ?? null) ?? principal?.roles ?? []
    const permissions = await this.accessControl?.permissionKeys(userId, tenantId ?? null) ?? principal?.scopes ?? []
    return {
      principal: principal ?? {id: user.id, strategy: "session"},
      user,
      tenant: organization,
      membership,
      scope: membership ? "SELF" : null,
      capabilities: this.config.capabilities,
      permissions,
    }
  }

  // ---- MFA challenge helpers -------------------------------------------------

  verifyMfaChallenge(token: string): {userId: string; jti: string; methods: string[]} {
    let claims: any
    try {
      claims = verifyJwt(token, this.secret(), {
        issuer: this.issuer(),
        audience: "raiton-auth:mfa",
        clockToleranceSec: 5,
      })
    } catch {
      throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    }
    if (claims.type !== "mfa" || !claims.sub || !claims.jti) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    if (this.consumedMfa.has(String(claims.jti))) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    return {
      userId: String(claims.sub),
      jti: String(claims.jti),
      methods: Array.isArray(claims.methods) ? claims.methods.map(String) : [],
    }
  }

  consumeMfaChallenge(jti: string): void {
    this.consumedMfa.add(jti)
  }

  async completeMfa(token: string, code: string, ctx: RequestContext = {}): Promise<SignInResult> {
    const challenge = this.verifyMfaChallenge(token)
    const user = await this.adapter.users.findById(challenge.userId)
    if (!user || user.deletedAt || user.status !== "active") throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)
    const factors = await this.adapter.mfaFactors.findMany({userId: user.id, status: "active"})
    const {valid, factorType} = await this.verifyMfaCode(user.id, code, factors)
    if (!valid) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    this.consumeMfaChallenge(challenge.jti)
    await recordAudit(this.deps, {
      type: "auth.mfa.verified",
      actorId: user.id,
      metadata: {factorType},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthMfaVerified, {
      userId: user.id,
      factorType,
    }, {actorId: user.id, correlationId: ctx.requestId})
    return this.openSessionForUser(user.id, ctx, "mfa")
  }

  private async verifyMfaCode(
    userId: string,
    code: string,
    factors: Array<{id: string; type: string; secretEncrypted?: string | null}>,
  ): Promise<{valid: boolean; factorType: string}> {
    const {verifyTotp, decryptSecret} = await import("../utils/crypto.ts")
    const pepper = process.env[this.config.secrets.mfaPepperEnv] ?? ""
    for (const factor of factors) {
      if (factor.type === "totp" && factor.secretEncrypted) {
        const secret = decryptSecret(factor.secretEncrypted, pepper)
        if (verifyTotp(secret, code, this.config.mfa.totpWindow)) {
          await this.adapter.mfaFactors.update(factor.id, {lastUsedAt: iso(this.deps.now())})
          return {valid: true, factorType: "totp"}
        }
      }
    }
    const recovery = await this.adapter.recoveryCodes.findMany({userId, status: "active"})
    for (const record of recovery) {
      if (hashPin(code, pepper) === record.codeHash) {
        await this.adapter.recoveryCodes.update(record.id, {status: "used", usedAt: iso(this.deps.now())})
        return {valid: true, factorType: "recovery"}
      }
    }
    return {valid: false, factorType: "unknown"}
  }

  // ---- Administration --------------------------------------------------------

  async adminCreateUser(input: SignUpInput & {status?: AuthUser["status"]; temporaryPassword?: boolean}, ctx: RequestContext = {}): Promise<{user: UserView; temporaryPassword?: string}> {
    const temporaryPassword = input.temporaryPassword ? randomCode(16) : input.password
    const user = await this.signUp({...input, password: temporaryPassword}, ctx)
    if (input.status && input.status !== "active") {
      await this.adapter.users.update(user.id, {status: input.status})
    }
    return {user, temporaryPassword: input.temporaryPassword ? temporaryPassword : undefined}
  }

  async adminListUsers(filter: {search?: string; tenantId?: string | null; status?: string; limit?: number; offset?: number} = {}): Promise<{items: UserView[]; total: number; limit: number; offset: number}> {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50))
    const offset = Math.max(0, filter.offset ?? 0)
    const all = await this.adapter.users.findMany(filter.tenantId !== undefined ? {tenantId: filter.tenantId} : undefined)
    const filtered = all.filter(user => {
      if (filter.status && user.status !== filter.status) return false
      if (!filter.search) return true
      const search = filter.search.toLowerCase()
      return [user.email, user.username, user.phone, user.businessId]
        .some(value => value?.toLowerCase().includes(search))
    })
    return {
      items: filtered.slice(offset, offset + limit).map(user => this.view(user)),
      total: filtered.length,
      limit,
      offset,
    }
  }

  async adminSetStatus(userId: string, status: AuthUser["status"], ctx: RequestContext = {}): Promise<UserView> {
    const user = await this.adapter.users.findById(userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    if (user.status === "active" && status !== "active") {
      await this.revokeAllSessions(userId, undefined, ctx)
    }
    const updated = await this.adapter.users.update(userId, {
      status,
      ...(status === "deleted" ? {deletedAt: iso(this.deps.now())} : {}),
    })
    await recordAudit(this.deps, {
      type: "auth.user.status.changed",
      actorId: ctx.actorId,
      metadata: {userId, status},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthUserStatusChanged, {
      userId,
      status,
    }, {actorId: ctx.actorId, correlationId: ctx.requestId})
    return this.view(updated!)
  }

  async adminDeleteUser(userId: string, ctx: RequestContext = {}): Promise<void> {
    const memberships = await this.adapter.memberships.findMany({userId, status: "active", isFounder: true})
    for (const membership of memberships) {
      const founders = await this.adapter.memberships.count({
        organizationId: membership.organizationId,
        isFounder: true,
        status: "active",
      })
      if (founders <= 1) {
        throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED, {
          reason: "last-founder",
          organizationId: membership.organizationId,
          hint: "Transférez la propriété avant de supprimer ce compte.",
        })
      }
    }
    await this.adminSetStatus(userId, "deleted", ctx)
  }

  async adminResetPassword(userId: string, ctx: RequestContext = {}): Promise<{password: string}> {
    const credential = await this.passwordCredential(userId)
    if (!credential) throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    const password = randomCode(16)
    await this.adapter.credentials.update(credential.id, {
      secretHash: await this.deps.hasher.hash(password),
      algorithm: this.config.password.algorithm,
    })
    await this.revokeAllSessions(userId, undefined, ctx)
    return {password}
  }
}
