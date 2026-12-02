import {createOAuth2Strategy} from "raiton/auth"
import type {AuthStrategyInterface} from "raiton/types"
import type {
  AuthIdentityProvider,
  AuthMfaFactor,
  AuthOAuthAuthorizationCode,
  AuthOAuthClient,
  AuthOAuthToken,
  AuthOtpChallenge,
  AuthRecoveryCode,
  AuthUser,
  MfaFactorType,
  OtpChannel,
  SignInResult,
  WebAuthnOptions,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {
  addSeconds,
  assertCapability,
  identifierHash,
  iso,
  normalizeEmail,
  recordAudit,
  type ServiceDependencies,
} from "./support.ts"
import {
  decryptSecret,
  encryptSecret,
  hashPin,
  pkceChallenge,
  randomCode,
  randomId,
  randomToken,
  sha256,
  signJwt,
  totpCode,
  totpUri,
  verifyJwt,
  verifyPkce,
  verifyTotp,
} from "../utils/crypto.ts"
import {AUTH_EVENTS} from "../events.ts"
import type {IdentityService, RequestContext} from "./identity.ts"
import type {NotificationService} from "./notifications.ts"
import type {AccessControlService} from "./access-control.ts"

interface ChallengeRecord {
  challenge: string
  type: "registration" | "authentication"
  userId: string
  expiresAt: number
  origin?: string
  credentialId?: string
}

export interface OAuthAuthorizeInput {
  clientId: string
  redirectUri: string
  scopes: string[]
  state?: string
  codeChallenge: string
  codeChallengeMethod?: string
}

export interface OAuthTokenInput {
  grantType: string
  code?: string
  redirectUri?: string
  codeVerifier?: string
  refreshToken?: string
  clientId: string
  clientSecret?: string
}

export class FederationService {
  identity!: IdentityService
  notifications?: NotificationService
  accessControl?: AccessControlService

  private readonly otpWindow = new Map<string, number>()
  private readonly webauthnChallenges = new Map<string, ChallengeRecord>()
  private readonly federationStrategies = new Map<string, AuthStrategyInterface>()

  constructor(private readonly deps: ServiceDependencies) {}

  private get adapter() {
    return this.deps.adapter
  }

  private get config() {
    return this.deps.config
  }

  private pepper(): string {
    const name = this.config.secrets.mfaPepperEnv
    const value = process.env[name]
    if (!value) throw new AuthError(AUTH_ERRORS.SECRET_MISSING, {env: name})
    return value
  }

  // -------------------------------------------------------------------------
  // OTP
  // -------------------------------------------------------------------------

  async requestOtp(input: {contact: string; channel: OtpChannel; purpose?: string}, ctx: RequestContext = {}): Promise<{challengeId: string; expiresAt: string}> {
    await assertCapability(this.deps, "federation")
    if (!this.config.otp.provider) throw new AuthError(AUTH_ERRORS.OTP_PROVIDER_MISSING)
    if (!input.contact?.trim()) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {field: "contact"})
    const contact = input.channel === "email" ? normalizeEmail(input.contact) : input.contact.replace(/[^\d+]/g, "")
    const contactHash = identifierHash(`${input.channel}:${contact}`)
    const now = this.deps.now()
    const previous = this.otpWindow.get(contactHash)
    if (previous && now - previous < this.config.otp.resendWindowSeconds * 1000) {
      throw new AuthError(AUTH_ERRORS.RATE_LIMITED, {
        retryAfterSeconds: Math.ceil((this.config.otp.resendWindowSeconds * 1000 - (now - previous)) / 1000),
      })
    }
    this.otpWindow.set(contactHash, now)

    const code = randomCode(this.config.otp.length)
    const challenge = await this.adapter.otpChallenges.create({
      contactHash,
      contact,
      channel: input.channel,
      codeHash: hashPin(code, this.pepper()),
      expiresAt: addSeconds(now, this.config.otp.ttlSeconds),
      attempts: 0,
      status: "pending",
      consumedAt: null,
      purpose: input.purpose ?? null,
    })
    await this.notifications?.otp(contact, input.channel, code, input.purpose, ctx)
    await recordAudit(this.deps, {
      type: "auth.otp.requested",
      actorId: ctx.actorId,
      metadata: {contactHash, channel: input.channel, purpose: input.purpose},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthOtpRequested, {
      contactHash,
      channel: input.channel,
      purpose: input.purpose,
    }, {actorId: ctx.actorId, correlationId: ctx.requestId})
    return {challengeId: challenge.id, expiresAt: challenge.expiresAt}
  }

  async verifyOtp(input: {contact: string; channel: OtpChannel; code: string; purpose?: string}, ctx: RequestContext = {}): Promise<{verified: boolean; userId?: string}> {
    await assertCapability(this.deps, "federation")
    const contact = input.channel === "email" ? normalizeEmail(input.contact) : input.contact.replace(/[^\d+]/g, "")
    const contactHash = identifierHash(`${input.channel}:${contact}`)
    const challenge = await this.adapter.otpChallenges.findOne({
      contactHash,
      status: "pending",
      ...(input.purpose ? {purpose: input.purpose} : {}),
    })
    if (!challenge) throw new AuthError(AUTH_ERRORS.OTP_INVALID)
    if (Date.parse(challenge.expiresAt) <= this.deps.now()) {
      await this.adapter.otpChallenges.update(challenge.id, {status: "expired"})
      throw new AuthError(AUTH_ERRORS.OTP_EXPIRED)
    }
    if (challenge.attempts >= this.config.otp.maxAttempts) {
      await this.adapter.otpChallenges.update(challenge.id, {status: "locked"})
      throw new AuthError(AUTH_ERRORS.OTP_LOCKED)
    }
    if (hashPin(input.code, this.pepper()) !== challenge.codeHash) {
      await this.adapter.otpChallenges.update(challenge.id, {attempts: challenge.attempts + 1})
      throw new AuthError(AUTH_ERRORS.OTP_INVALID)
    }
    await this.adapter.otpChallenges.update(challenge.id, {
      status: "consumed",
      consumedAt: iso(this.deps.now()),
    })
    const user = await this.adapter.users.findOne(
      input.channel === "email" ? {email: contact} : {phone: contact},
    )
    if (user) {
      await this.adapter.users.update(user.id, input.channel === "email"
        ? {emailVerifiedAt: iso(this.deps.now())}
        : {phoneVerifiedAt: iso(this.deps.now())})
    }
    await recordAudit(this.deps, {
      type: "auth.otp.verified",
      actorId: user?.id ?? ctx.actorId,
      metadata: {contactHash, channel: input.channel},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthOtpVerified, {
      contactHash,
      channel: input.channel,
    }, {actorId: user?.id, correlationId: ctx.requestId})
    return {verified: true, userId: user?.id}
  }

  // -------------------------------------------------------------------------
  // MFA — TOTP, recovery codes and WebAuthn
  // -------------------------------------------------------------------------

  async methods(userId: string): Promise<Array<{id: string; type: MfaFactorType; label: string | null; status: string; lastUsedAt: string | null; credentials?: number}>> {
    const factors = await this.adapter.mfaFactors.findMany({userId})
    return factors.map(factor => ({
      id: factor.id,
      type: factor.type,
      label: factor.label ?? null,
      status: factor.status,
      lastUsedAt: factor.lastUsedAt ?? null,
      ...(factor.type === "webauthn"
        ? {credentials: undefined}
        : {}),
    }))
  }

  async enrollTotp(userId: string, ctx: RequestContext = {}): Promise<{secret: string; uri: string; factorId: string}> {
    await assertCapability(this.deps, "federation")
    const existing = await this.adapter.mfaFactors.findOne({userId, type: "totp", status: "active"})
    if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {hint: "TOTP est déjà activé."})
    const user = await this.adapter.users.findById(userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    const secret = (await import("../utils/crypto.ts")).generateTotpSecret()
    const factor = await this.adapter.mfaFactors.create({
      userId,
      type: "totp",
      secretEncrypted: encryptSecret(secret, this.pepper()),
      status: "pending",
      lastUsedAt: null,
      label: "Application d'authentification",
    })
    await recordAudit(this.deps, {
      type: "auth.mfa.enrollment.started",
      actorId: userId,
      metadata: {factorId: factor.id, factorType: "totp"},
    }, ctx)
    return {
      secret,
      uri: totpUri(secret, user.email ?? user.username ?? user.id, this.config.mfa.webauthn.rpName),
      factorId: factor.id,
    }
  }

  async verifyTotpEnrollment(userId: string, factorId: string, code: string, ctx: RequestContext = {}): Promise<{recoveryCodes: string[]}> {
    await assertCapability(this.deps, "federation")
    const factor = await this.adapter.mfaFactors.findById(factorId)
    if (!factor || factor.userId !== userId || factor.type !== "totp") throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    if (!factor.secretEncrypted) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    const secret = decryptSecret(factor.secretEncrypted, this.pepper())
    if (!verifyTotp(secret, code, this.config.mfa.totpWindow)) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    await this.adapter.mfaFactors.update(factor.id, {status: "active", lastUsedAt: iso(this.deps.now())})
    const recoveryCodes = await this.generateRecoveryCodes(userId, ctx)
    await recordAudit(this.deps, {
      type: "auth.mfa.enabled",
      actorId: userId,
      metadata: {factorType: "totp"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthMfaEnabled, {
      userId,
      factorType: "totp",
    }, {actorId: userId, correlationId: ctx.requestId})
    return {recoveryCodes}
  }

  async generateRecoveryCodes(userId: string, ctx: RequestContext = {}): Promise<string[]> {
    await assertCapability(this.deps, "federation")
    const existing = await this.adapter.recoveryCodes.findMany({userId, status: "active"})
    for (const record of existing) {
      await this.adapter.recoveryCodes.update(record.id, {status: "used", usedAt: iso(this.deps.now())})
    }
    const codes: string[] = []
    for (let index = 0; index < this.config.mfa.recoveryCodeCount; index += 1) {
      const code = `${randomToken(4).replace(/[^a-zA-Z0-9]/g, "").slice(0, 5)}-${randomToken(4).replace(/[^a-zA-Z0-9]/g, "").slice(0, 5)}`
      codes.push(code)
      await this.adapter.recoveryCodes.create({
        userId,
        codeHash: hashPin(code, this.pepper()),
        status: "active",
        usedAt: null,
      })
    }
    const factor = await this.adapter.mfaFactors.findOne({userId, type: "recovery"})
    if (!factor) {
      await this.adapter.mfaFactors.create({
        userId,
        type: "recovery",
        secretEncrypted: null,
        status: "active",
        label: "Codes de récupération",
      })
    }
    await recordAudit(this.deps, {type: "auth.mfa.recovery.generated", actorId: userId}, ctx)
    return codes
  }

  async verifyRecoveryCode(userId: string, code: string): Promise<boolean> {
    const pepper = this.pepper()
    const records = await this.adapter.recoveryCodes.findMany({userId, status: "active"})
    for (const record of records) {
      if (hashPin(code.trim(), pepper) === record.codeHash) {
        await this.adapter.recoveryCodes.update(record.id, {status: "used", usedAt: iso(this.deps.now())})
        return true
      }
    }
    return false
  }

  async completeMfa(mfaToken: string, code: string, ctx: RequestContext = {}): Promise<SignInResult> {
    const challenge = this.identity.verifyMfaChallenge(mfaToken)
    if (await this.verifyRecoveryCode(challenge.userId, code)) {
      this.identity.consumeMfaChallenge(challenge.jti)
      await recordAudit(this.deps, {
        type: "auth.mfa.verified",
        actorId: challenge.userId,
        metadata: {factorType: "recovery"},
      }, ctx)
      return this.identity.openSessionForUser(challenge.userId, ctx, "recovery")
    }
    return this.identity.completeMfa(mfaToken, code, ctx)
  }

  async removeMethod(userId: string, methodId: string, ctx: RequestContext = {}): Promise<void> {
    const factor = await this.adapter.mfaFactors.findById(methodId)
    if (!factor || factor.userId !== userId) throw new AuthError(AUTH_ERRORS.MFA_INVALID)
    const active = await this.adapter.mfaFactors.findMany({userId, status: "active"})
    if (active.length <= 1) throw new AuthError(AUTH_ERRORS.MFA_LAST_FACTOR)
    if (factor.type === "webauthn") {
      const credentials = await this.adapter.webauthnCredentials.findMany({userId})
      for (const credential of credentials) await this.adapter.webauthnCredentials.delete(credential.id)
    }
    await this.adapter.mfaFactors.update(factor.id, {status: "disabled"})
    await recordAudit(this.deps, {type: "auth.mfa.removed", actorId: userId, metadata: {methodId}}, ctx)
  }

  async webauthnRegisterOptions(userId: string, ctx: RequestContext = {}): Promise<WebAuthnOptions> {
    await assertCapability(this.deps, "federation")
    this.assertWebAuthnOrigin(ctx)
    const user = await this.adapter.users.findById(userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    const challenge = randomToken(32)
    this.webauthnChallenges.set(challenge, {
      challenge,
      type: "registration",
      userId,
      expiresAt: this.deps.now() + 5 * 60 * 1000,
      origin: ctx.userAgent,
    })
    return {
      challenge,
      rp: {
        name: this.config.mfa.webauthn.rpName,
        id: this.config.mfa.webauthn.rpId,
      },
      user: {
        id: user.id,
        name: user.email ?? user.username ?? user.id,
        displayName: user.profile?.firstName
          ? `${user.profile.firstName} ${user.profile.lastName ?? ""}`.trim()
          : (user.username ?? user.email ?? user.id),
      },
      pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -257}],
      timeout: 300_000,
      attestation: "none",
    }
  }

  async webauthnRegisterVerify(userId: string, input: {challenge: string; credentialId: string; publicKey: string; counter?: number; transports?: string[]; deviceName?: string}, ctx: RequestContext = {}): Promise<void> {
    this.assertWebAuthnOrigin(ctx)
    const record = this.webauthnChallenges.get(input.challenge)
    if (!record || record.type !== "registration" || record.userId !== userId || record.expiresAt <= this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.WEBAUTHN_CHALLENGE)
    }
    this.webauthnChallenges.delete(input.challenge)
    if (!input.credentialId || !input.publicKey) throw new AuthError(AUTH_ERRORS.WEBAUTHN_CHALLENGE)
    const existing = await this.adapter.webauthnCredentials.findOne({credentialId: input.credentialId})
    if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT)
    await this.adapter.webauthnCredentials.create({
      userId,
      credentialId: input.credentialId,
      publicKey: input.publicKey,
      counter: input.counter ?? 0,
      transports: input.transports ?? [],
      deviceName: input.deviceName ?? null,
    })
    const factor = await this.adapter.mfaFactors.findOne({userId, type: "webauthn"})
    if (!factor) {
      await this.adapter.mfaFactors.create({
        userId,
        type: "webauthn",
        secretEncrypted: null,
        status: "active",
        label: input.deviceName ?? "Passkey",
      })
    }
    await recordAudit(this.deps, {
      type: "auth.webauthn.registered",
      actorId: userId,
      metadata: {credentialId: input.credentialId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthMfaEnabled, {
      userId,
      factorType: "webauthn",
    }, {actorId: userId, correlationId: ctx.requestId})
  }

  async webauthnAuthOptions(identifier?: string): Promise<WebAuthnOptions & {allowCredentials?: Array<{id: string; type: string; transports?: string[]}>}> {
    await assertCapability(this.deps, "federation")
    const challenge = randomToken(32)
    let userId = ""
    let allowCredentials: Array<{id: string; type: string; transports?: string[]}> = []
    if (identifier) {
      const user = await this.adapter.users.findOne({email: normalizeEmail(identifier)})
        ?? await this.adapter.users.findOne({username: identifier})
      if (user) {
        userId = user.id
        const credentials = await this.adapter.webauthnCredentials.findMany({userId: user.id})
        allowCredentials = credentials.map(credential => ({
          id: credential.credentialId,
          type: "public-key",
          transports: credential.transports,
        }))
      }
    }
    this.webauthnChallenges.set(challenge, {
      challenge,
      type: "authentication",
      userId,
      expiresAt: this.deps.now() + 5 * 60 * 1000,
    })
    return {
      challenge,
      rp: {name: this.config.mfa.webauthn.rpName, id: this.config.mfa.webauthn.rpId},
      timeout: 300_000,
      userVerification: "preferred",
      allowCredentials,
    } as any
  }

  async webauthnAuthVerify(input: {challenge: string; credentialId: string; counter: number}, ctx: RequestContext = {}): Promise<SignInResult> {
    const record = this.webauthnChallenges.get(input.challenge)
    if (!record || record.type !== "authentication" || record.expiresAt <= this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.WEBAUTHN_CHALLENGE)
    }
    const credential = await this.adapter.webauthnCredentials.findOne({credentialId: input.credentialId})
    if (!credential) throw new AuthError(AUTH_ERRORS.WEBAUTHN_CHALLENGE)
    if (record.userId && record.userId !== credential.userId) throw new AuthError(AUTH_ERRORS.WEBAUTHN_CHALLENGE)
    this.webauthnChallenges.delete(input.challenge)
    if (input.counter <= credential.counter) throw new AuthError(AUTH_ERRORS.WEBAUTHN_COUNTER)
    await this.adapter.webauthnCredentials.update(credential.id, {counter: input.counter})
    const factor = await this.adapter.mfaFactors.findOne({userId: credential.userId, type: "webauthn", status: "active"})
    if (factor) await this.adapter.mfaFactors.update(factor.id, {lastUsedAt: iso(this.deps.now())})
    await recordAudit(this.deps, {
      type: "auth.webauthn.authenticated",
      actorId: credential.userId,
      metadata: {credentialId: credential.id},
    }, ctx)
    return this.identity.openSessionForUser(credential.userId, ctx, "webauthn")
  }

  private assertWebAuthnOrigin(ctx: RequestContext): void {
    if (!this.config.mfa.webauthn.requireHttps) return
    const origins = this.config.mfa.webauthn.origins
    if (!origins.length) return
    const candidate = (ctx as any).origin
    if (candidate && !origins.includes(candidate)) throw new AuthError(AUTH_ERRORS.WEBAUTHN_ORIGIN)
  }

  // -------------------------------------------------------------------------
  // OAuth2 / OIDC server
  // -------------------------------------------------------------------------

  async seedOAuthScopes(): Promise<void> {
    const defaults = [
      {name: "openid", label: "OpenID", description: "Authentification OpenID Connect"},
      {name: "profile", label: "Profil", description: "Nom et profil public"},
      {name: "email", label: "Email", description: "Adresse email"},
      {name: "phone", label: "Téléphone", description: "Numéro de téléphone"},
      {name: "offline_access", label: "Accès hors ligne", description: "Jeton de rafraîchissement"},
    ]
    for (const scope of defaults) {
      const existing = await this.adapter.oauthScopes.findOne({name: scope.name})
      if (!existing) {
        await this.adapter.oauthScopes.create({
          ...scope,
          isDefault: this.config.oauth.defaultScopes.includes(scope.name),
          status: "active",
        })
      }
    }
  }

  async registerClient(actorId: string, input: {name: string; type: "public" | "confidential"; redirectUris: string[]; scopes?: string[]; organizationId?: string | null}, ctx: Record<string, any> = {}): Promise<{client: AuthOAuthClient; clientSecret?: string}> {
    await assertCapability(this.deps, "federation")
    if (!input.name?.trim()) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "name"})
    if (!input.redirectUris?.length) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "redirectUris"})
    for (const uri of input.redirectUris) {
      try {
        const parsed = new URL(uri)
        if (!["https:", "http:"].includes(parsed.protocol)) throw new Error()
        if (uri.includes("*")) throw new Error("wildcard")
      } catch {
        throw new AuthError(AUTH_ERRORS.OAUTH_REDIRECT_INVALID, {uri})
      }
    }
    const scopes = input.scopes?.length ? input.scopes : this.config.oauth.defaultScopes
    const known = await this.adapter.oauthScopes.findMany()
    for (const scope of scopes) {
      if (!known.some(item => item.name === scope && item.status === "active")) {
        throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "scopes", scope})
      }
    }
    const clientId = `client_${randomToken(16).replace(/[^a-zA-Z0-9]/g, "").slice(0, 20)}`
    const secret = input.type === "confidential" ? randomToken(32) : undefined
    const client = await this.adapter.oauthClients.create({
      clientId,
      secretHash: secret ? sha256(secret) : null,
      type: input.type,
      name: input.name.trim(),
      redirectUris: [...new Set(input.redirectUris)],
      scopes,
      status: "active",
      organizationId: input.organizationId ?? null,
    })
    await recordAudit(this.deps, {
      type: "auth.oauth.client.created",
      actorId,
      tenantId: input.organizationId ?? undefined,
      metadata: {clientId},
    }, ctx)
    return {client, clientSecret: secret}
  }

  async listClients(organizationId?: string | null): Promise<Omit<AuthOAuthClient, "secretHash">[]> {
    const clients = await this.adapter.oauthClients.findMany(
      organizationId !== undefined ? {organizationId: organizationId ?? null} : undefined,
    )
    return clients.map(({secretHash, ...client}) => client)
  }

  async updateClient(actorId: string, clientId: string, patch: Partial<{name: string; redirectUris: string[]; scopes: string[]; status: "active" | "disabled"}>, ctx: Record<string, any> = {}): Promise<AuthOAuthClient> {
    const client = await this.adapter.oauthClients.findOne({clientId})
    if (!client) throw new AuthError(AUTH_ERRORS.OAUTH_CLIENT_INVALID)
    if (patch.redirectUris) {
      for (const uri of patch.redirectUris) {
        if (!client.redirectUris.includes(uri)) {
          // An updated callback requires a new consent for security.
          const consents = await this.adapter.oauthConsents.findMany({clientId, status: "active"})
          for (const consent of consents) {
            if (consent.redirectUri !== uri) await this.adapter.oauthConsents.update(consent.id, {status: "revoked"})
          }
        }
      }
    }
    const updated = await this.adapter.oauthClients.update(client.id, patch)
    await recordAudit(this.deps, {type: "auth.oauth.client.updated", actorId, metadata: {clientId}}, ctx)
    return updated!
  }

  async listScopes(): Promise<Array<{name: string; label: string; description: string | null; isDefault: boolean; status: string}>> {
    const scopes = await this.adapter.oauthScopes.findMany(undefined, {orderBy: "name"})
    return scopes.map(scope => ({
      name: scope.name,
      label: scope.label,
      description: scope.description ?? null,
      isDefault: scope.isDefault,
      status: scope.status,
    }))
  }

  async createOAuthScope(actorId: string, input: {name: string; label: string; description?: string; isDefault?: boolean}, ctx: Record<string, any> = {}): Promise<void> {
    if (!input.name?.trim() || !input.label?.trim()) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "scope"})
    const existing = await this.adapter.oauthScopes.findOne({name: input.name})
    if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {field: "scope.name"})
    await this.adapter.oauthScopes.create({
      name: input.name,
      label: input.label,
      description: input.description ?? null,
      isDefault: input.isDefault ?? false,
      status: "active",
    })
    await recordAudit(this.deps, {type: "auth.oauth.scope.created", actorId, metadata: {scope: input.name}}, ctx)
  }

  async updateOAuthScope(actorId: string, name: string, patch: {label?: string; description?: string; isDefault?: boolean; status?: "active" | "disabled"}, ctx: Record<string, any> = {}): Promise<void> {
    const existing = await this.adapter.oauthScopes.findOne({name})
    if (!existing) throw new AuthError(AUTH_ERRORS.SETTING_UNKNOWN, {scope: name})
    await this.adapter.oauthScopes.update(existing.id, patch)
    await recordAudit(this.deps, {type: "auth.oauth.scope.updated", actorId, metadata: {scope: name}}, ctx)
  }

  async deleteOAuthScope(actorId: string, name: string, ctx: Record<string, any> = {}): Promise<void> {
    const existing = await this.adapter.oauthScopes.findOne({name})
    if (!existing) throw new AuthError(AUTH_ERRORS.SETTING_UNKNOWN, {scope: name})
    await this.adapter.oauthScopes.update(existing.id, {status: "disabled"})
    await recordAudit(this.deps, {type: "auth.oauth.scope.disabled", actorId, metadata: {scope: name}}, ctx)
  }

  private async clientFor(clientId: string): Promise<AuthOAuthClient> {
    const client = await this.adapter.oauthClients.findOne({clientId})
    if (!client || client.status !== "active") throw new AuthError(AUTH_ERRORS.OAUTH_CLIENT_INVALID)
    return client
  }

  async authorize(userId: string, input: OAuthAuthorizeInput): Promise<{code?: string; redirectUri?: string; state?: string; consentRequired?: boolean; scopes?: string[]; client?: {name: string; scopes: string[]}}> {
    await assertCapability(this.deps, "federation")
    const client = await this.clientFor(input.clientId)
    if (!client.redirectUris.includes(input.redirectUri)) {
      throw new AuthError(AUTH_ERRORS.OAUTH_REDIRECT_INVALID)
    }
    if (input.codeChallengeMethod && input.codeChallengeMethod !== "S256") {
      throw new AuthError(AUTH_ERRORS.OAUTH_PKCE_INVALID)
    }
    if (!input.codeChallenge) throw new AuthError(AUTH_ERRORS.OAUTH_PKCE_INVALID)
    const requested = input.scopes.length ? input.scopes : client.scopes
    if (requested.some(scope => !client.scopes.includes(scope))) {
      throw new AuthError(AUTH_ERRORS.OAUTH_CLIENT_INVALID, {hint: "Scope non autorisé pour ce client."})
    }
    const consent = await this.adapter.oauthConsents.findOne({
      clientId: client.clientId,
      userId,
      redirectUri: input.redirectUri,
      status: "active",
    })
    const consented = consent && requested.every(scope => consent.scopes.includes(scope))
    if (!consented) {
      return {
        consentRequired: true,
        scopes: requested,
        client: {name: client.name, scopes: client.scopes},
      }
    }
    const code = randomToken(32)
    await this.adapter.oauthCodes.create({
      codeHash: sha256(code),
      clientId: client.clientId,
      userId,
      redirectUri: input.redirectUri,
      pkceChallenge: input.codeChallenge,
      scopes: requested,
      expiresAt: addSeconds(this.deps.now(), this.config.oauth.authorizationCodeSeconds),
      consumedAt: null,
      tenantId: (await this.adapter.users.findById(userId))?.lastOrganizationId ?? null,
    })
    await recordAudit(this.deps, {
      type: "auth.oauth.authorization.granted",
      actorId: userId,
      metadata: {clientId: client.clientId},
    })
    return {code, redirectUri: input.redirectUri, state: input.state}
  }

  async grantConsent(userId: string, input: {clientId: string; redirectUri: string; scopes: string[]}, ctx: RequestContext = {}): Promise<void> {
    const client = await this.clientFor(input.clientId)
    if (!client.redirectUris.includes(input.redirectUri)) throw new AuthError(AUTH_ERRORS.OAUTH_REDIRECT_INVALID)
    if (input.scopes.some(scope => !client.scopes.includes(scope))) throw new AuthError(AUTH_ERRORS.OAUTH_CLIENT_INVALID)
    const existing = await this.adapter.oauthConsents.findOne({
      clientId: client.clientId,
      userId,
      redirectUri: input.redirectUri,
    })
    if (existing) {
      await this.adapter.oauthConsents.update(existing.id, {
        scopes: [...new Set([...existing.scopes, ...input.scopes])],
        status: "active",
      })
    } else {
      await this.adapter.oauthConsents.create({
        clientId: client.clientId,
        userId,
        redirectUri: input.redirectUri,
        scopes: input.scopes,
        status: "active",
      })
    }
    await recordAudit(this.deps, {
      type: "auth.oauth.consent.granted",
      actorId: userId,
      metadata: {clientId: client.clientId, scopes: input.scopes},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthOAuthConsentGranted, {
      userId,
      clientId: client.clientId,
      scopes: input.scopes,
    }, {actorId: userId, correlationId: ctx.requestId})
  }

  async revokeConsent(userId: string, clientId: string, redirectUri: string, ctx: RequestContext = {}): Promise<void> {
    const consent = await this.adapter.oauthConsents.findOne({
      clientId,
      userId,
      redirectUri,
      status: "active",
    })
    if (!consent) return
    await this.adapter.oauthConsents.update(consent.id, {status: "revoked"})
    const tokens = await this.adapter.oauthTokens.findMany({subject: userId, clientId})
    for (const token of tokens) {
      if (!token.revokedAt) await this.adapter.oauthTokens.update(token.id, {revokedAt: iso(this.deps.now())})
    }
    await recordAudit(this.deps, {type: "auth.oauth.consent.revoked", actorId: userId, metadata: {clientId}}, ctx)
  }

  async token(input: OAuthTokenInput): Promise<Record<string, unknown>> {
    await assertCapability(this.deps, "federation")
    const client = await this.clientFor(input.clientId)
    if (client.type === "confidential") {
      if (!input.clientSecret || !client.secretHash || sha256(input.clientSecret) !== client.secretHash) {
        throw new AuthError(AUTH_ERRORS.OAUTH_CLIENT_INVALID)
      }
    }
    if (input.grantType === "authorization_code") {
      if (!input.code || !input.redirectUri) throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
      const record = await this.adapter.oauthCodes.findOne({codeHash: sha256(input.code)})
      if (!record || record.consumedAt || record.clientId !== client.clientId) {
        throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
      }
      if (Date.parse(record.expiresAt) <= this.deps.now()) throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
      if (record.redirectUri !== input.redirectUri) throw new AuthError(AUTH_ERRORS.OAUTH_REDIRECT_INVALID)
      if (!input.codeVerifier || !verifyPkce(input.codeVerifier, record.pkceChallenge)) {
        throw new AuthError(AUTH_ERRORS.OAUTH_PKCE_INVALID)
      }
      await this.adapter.oauthCodes.update(record.id, {consumedAt: iso(this.deps.now())})
      return this.issueOAuthTokens(client, record.userId, record.scopes, record.tenantId ?? null)
    }
    if (input.grantType === "refresh_token") {
      if (!input.refreshToken) throw new AuthError(AUTH_ERRORS.OAUTH_GRANT_INVALID)
      return this.refreshOAuthToken(client, input.refreshToken)
    }
    throw new AuthError(AUTH_ERRORS.OAUTH_GRANT_INVALID, {grantType: input.grantType})
  }

  private async issueOAuthTokens(client: AuthOAuthClient, userId: string, scopes: string[], tenantId: string | null): Promise<Record<string, unknown>> {
    const accessToken = signJwt({
      sub: userId,
      tid: tenantId ?? undefined,
      scopes,
      type: "access",
      oauth: true,
      client_id: client.clientId,
    } as any, this.oauthSecret(), {
      expiresIn: this.config.oauth.accessTokenSeconds,
      issuer: this.config.oauth.issuer,
      audience: `oauth:${client.clientId}`,
    })
    const refreshToken = randomToken(48)
    const familyId = randomId()
    await this.adapter.oauthTokens.create({
      tokenHash: sha256(accessToken),
      subject: userId,
      clientId: client.clientId,
      scopes,
      expiresAt: addSeconds(this.deps.now(), this.config.oauth.accessTokenSeconds),
      revokedAt: null,
      familyId,
      metadata: {kind: "access", tenantId},
    })
    await this.adapter.oauthTokens.create({
      tokenHash: sha256(refreshToken),
      subject: userId,
      clientId: client.clientId,
      scopes,
      expiresAt: addSeconds(this.deps.now(), this.config.oauth.refreshTokenSeconds),
      revokedAt: null,
      familyId,
      metadata: {kind: "refresh", tenantId},
    })
    await this.deps.events.publish(AUTH_EVENTS.AuthOAuthTokenIssued, {
      clientId: client.clientId,
      subject: userId,
      familyId,
    }, {actorId: userId, tenantId: tenantId ?? undefined})
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: this.config.oauth.accessTokenSeconds,
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    }
  }

  private async refreshOAuthToken(client: AuthOAuthClient, refreshToken: string): Promise<Record<string, unknown>> {
    const record = await this.adapter.oauthTokens.findOne({tokenHash: sha256(refreshToken)})
    if (!record || record.clientId !== client.clientId) throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
    if (record.metadata?.kind !== "refresh") throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
    if (record.revokedAt) {
      // Reuse of a revoked refresh token revokes the whole family.
      const family = await this.adapter.oauthTokens.findMany({familyId: record.familyId})
      for (const token of family) await this.adapter.oauthTokens.update(token.id, {revokedAt: iso(this.deps.now())})
      throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
    }
    if (Date.parse(record.expiresAt) <= this.deps.now()) throw new AuthError(AUTH_ERRORS.OAUTH_CODE_INVALID)
    await this.adapter.oauthTokens.update(record.id, {revokedAt: iso(this.deps.now())})
    return this.issueOAuthTokens(client, record.subject, record.scopes, (record.metadata?.tenantId as string) ?? null)
  }

  private oauthSecret(): string {
    const name = this.config.secrets.accessTokenEnv
    const value = process.env[name]
    if (!value) throw new AuthError(AUTH_ERRORS.SECRET_MISSING, {env: name})
    return value
  }

  async userinfo(accessToken: string): Promise<Record<string, unknown>> {
    let claims: any
    try {
      claims = verifyJwt(accessToken, this.oauthSecret(), {
        issuer: this.config.oauth.issuer,
        clockToleranceSec: 5,
      })
    } catch {
      throw new AuthError(AUTH_ERRORS.SESSION_EXPIRED)
    }
    if (!claims.oauth || !claims.client_id) throw new AuthError(AUTH_ERRORS.SESSION_UNKNOWN)
    const record = await this.adapter.oauthTokens.findOne({tokenHash: sha256(accessToken)})
    if (!record || record.revokedAt) throw new AuthError(AUTH_ERRORS.SESSION_REVOKED)
    if (Date.parse(record.expiresAt) <= this.deps.now()) throw new AuthError(AUTH_ERRORS.SESSION_EXPIRED)
    const user = await this.adapter.users.findById(String(claims.sub))
    if (!user || user.deletedAt || user.status !== "active") throw new AuthError(AUTH_ERRORS.ACCOUNT_DISABLED)
    const scopes = new Set<string>(record.scopes)
    const output: Record<string, unknown> = {sub: user.id}
    if (scopes.has("profile")) {
      output.name = [user.profile?.firstName, user.profile?.lastName].filter(Boolean).join(" ") || user.username
      output.preferred_username = user.username
      output.picture = user.profile?.avatarUrl
    }
    if (scopes.has("email")) {
      output.email = user.email
      output.email_verified = Boolean(user.emailVerifiedAt)
    }
    if (scopes.has("phone")) {
      output.phone_number = user.phone
      output.phone_number_verified = Boolean(user.phoneVerifiedAt)
    }
    return output
  }

  async revokeOAuthToken(token: string, ctx: RequestContext = {}): Promise<void> {
    const record = await this.adapter.oauthTokens.findOne({tokenHash: sha256(token)})
    if (!record) return
    const family = await this.adapter.oauthTokens.findMany({familyId: record.familyId})
    for (const item of family) await this.adapter.oauthTokens.update(item.id, {revokedAt: iso(this.deps.now())})
    await this.deps.events.publish(AUTH_EVENTS.AuthOAuthTokenRevoked, {
      clientId: record.clientId,
      tokenHash: record.tokenHash,
    }, {actorId: record.subject, correlationId: ctx.requestId})
  }

  async introspect(token: string): Promise<{active: boolean; [key: string]: unknown}> {
    const record = await this.adapter.oauthTokens.findOne({tokenHash: sha256(token)})
    if (!record || record.revokedAt || Date.parse(record.expiresAt) <= this.deps.now()) {
      return {active: false}
    }
    return {
      active: true,
      sub: record.subject,
      client_id: record.clientId,
      scope: record.scopes.join(" "),
      exp: Math.floor(Date.parse(record.expiresAt) / 1000),
    }
  }

  discovery(): Record<string, unknown> {
    const issuer = this.config.oauth.issuer
    return {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      introspection_endpoint: `${issuer}/oauth/introspect`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: this.config.oauth.defaultScopes,
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["HS256"],
    }
  }

  jwks(): Record<string, unknown> {
    // HS256 tokens are verified with the configured secret; no public key is
    // exposed. An asymmetric provider can override this method.
    return {keys: []}
  }

  // -------------------------------------------------------------------------
  // External federation — the redirect, state and PKCE remain Raiton's.
  // -------------------------------------------------------------------------

  async registerIdentityProvider(actorId: string, input: Omit<AuthIdentityProvider, "id" | "createdAt" | "updatedAt" | "status"> & {status?: AuthIdentityProvider["status"]}): Promise<AuthIdentityProvider> {
    const existing = await this.adapter.identityProviders.findOne({type: input.type, slug: input.slug})
    if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {field: "provider.slug"})
    const provider = await this.adapter.identityProviders.create({
      ...input,
      status: input.status ?? "active",
    })
    await recordAudit(this.deps, {type: "auth.federation.provider.created", actorId, metadata: {slug: input.slug}}, {})
    return provider
  }

  private async providerStrategy(slug: string): Promise<AuthStrategyInterface> {
    const cached = this.federationStrategies.get(slug)
    if (cached) return cached
    const provider = await this.adapter.identityProviders.findOne({slug, status: "active"})
    if (!provider) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "identityProvider", slug})
    const config = provider.configuration as Record<string, any>
    const service = this
    const strategy = createOAuth2Strategy(`federation:${slug}`, {
      type: (config.type as any) ?? "oidc",
      authorizationUrl: config.authorizationUrl,
      tokenUrl: config.tokenUrl,
      userInfoUrl: config.userInfoUrl,
      clientIdEnv: config.clientIdEnv,
      clientSecretEnv: config.clientSecretEnv,
      redirectUrl: config.redirectUrl,
      scopes: config.scopes,
      pkce: config.pkce !== false,
      stateTtlSec: config.stateTtlSec ?? 600,
      async verify(profile: any) {
        const externalId = String(profile.sub ?? profile.id ?? profile.email ?? "")
        if (!externalId) return null
        const linked = await service.findByExternalId(slug, externalId)
        if (linked) {
          return {
            id: linked.id,
            strategy: `federation:${slug}`,
            attributes: {provider: slug, externalId},
            roles: [],
            scopes: [],
          }
        }
        const email = profile.email ? normalizeEmail(profile.email) : undefined
        const user = email ? await service.adapter.users.findOne({email}) : null
        if (user) {
          await service.linkExternalIdentity(user.id, slug, externalId, profile)
          return {
            id: user.id,
            strategy: `federation:${slug}`,
            attributes: {provider: slug, externalId},
            roles: [],
            scopes: [],
          }
        }
        if (provider.linkingRules?.autoCreate === true && email) {
          const created = await service.adapter.users.create({
            email,
            username: profile.preferred_username ?? email.split("@")[0],
            status: "active",
            emailVerifiedAt: profile.email_verified ? iso(service.deps.now()) : null,
            metadata: {externalIdentities: {[slug]: {externalId, profile}}},
          })
          return {
            id: created.id,
            strategy: `federation:${slug}`,
            attributes: {provider: slug, externalId},
            roles: [],
            scopes: [],
          }
        }
        return null
      },
    })
    this.federationStrategies.set(slug, strategy)
    return strategy
  }

  async federationStart(slug: string, context: any): Promise<{url: string; state: string}> {
    const strategy = await this.providerStrategy(slug)
    if (!strategy.redirect) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {slug})
    return strategy.redirect(context) as Promise<{url: string; state: string}>
  }

  async federationCallback(slug: string, context: any): Promise<any> {
    const strategy = await this.providerStrategy(slug)
    const credential = await strategy.extract(context)
    if (!credential) throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    const result = await strategy.authenticate(context, credential)
    if (!result.success || !result.principal) throw new AuthError(AUTH_ERRORS.INVALID_CREDENTIALS)
    return result.principal
  }

  async linkExternalIdentity(userId: string, slug: string, externalId: string, profile: Record<string, unknown>): Promise<void> {
    const user = await this.adapter.users.findById(userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    const metadata = {...(user.metadata ?? {})}
    const identities = {...(metadata.externalIdentities as Record<string, unknown> ?? {})}
    identities[slug] = {externalId, profile}
    await this.adapter.users.update(userId, {metadata: {...metadata, externalIdentities: identities}})
    await recordAudit(this.deps, {
      type: "auth.federation.linked",
      actorId: userId,
      metadata: {provider: slug},
    }, {})
  }

  async findByExternalId(slug: string, externalId: string): Promise<AuthUser | null> {
    const users = await this.adapter.users.findMany()
    return users.find(user => {
      const identities = user.metadata?.externalIdentities as Record<string, any> | undefined
      return identities?.[slug]?.externalId === externalId
    }) ?? null
  }

  async listIdentityProviders(): Promise<Array<Omit<AuthIdentityProvider, never>>> {
    const providers = await this.adapter.identityProviders.findMany()
    return providers.map(provider => ({
      ...provider,
      configuration: Object.fromEntries(Object.entries(provider.configuration).map(([key, value]) =>
        /secret/i.test(key) ? [key, "[redacted]"] : [key, value],
      )),
    }))
  }
}
