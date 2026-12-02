import {QueueManager} from "raiton/core"
import type {
  ActivityQuery,
  AuditQuery,
  AuthConsent,
  AuthLegalDocument,
  AuthPrivacyRequest,
  AuthRetentionPolicy,
  AuthUser,
  ConsentDecision,
  Page,
  PrivacyRequestType,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {
  addSeconds,
  assertCapability,
  iso,
  normalizeEmail,
  pageBounds,
  recordAudit,
  sanitizeMetadata,
  type ServiceDependencies,
} from "./support.ts"
import {
  base64UrlDecode,
  base64UrlEncode,
  randomId,
  randomToken,
  sha256,
  signValue,
  verifySignedValue,
} from "../utils/crypto.ts"
import {AUTH_EVENTS} from "../events.ts"
import type {IdentityService, RequestContext} from "./identity.ts"
import type {PreferencesService} from "./preferences.ts"
import type {OrganizationService} from "./organization.ts"
import type {NotificationService} from "./notifications.ts"

export interface PublishDocumentInput {
  type: string
  version: string
  language?: string
  title: string
  body: string
  effectiveAt?: string
  mandatoryPurposes?: string[]
  tenantId?: string | null
}

export interface ConsentInput {
  documentId: string
  purpose: string
  accepted: boolean
}

export class PrivacyService {
  identity!: IdentityService
  preferences?: PreferencesService
  organizations?: OrganizationService
  notifications?: NotificationService

  constructor(private readonly deps: ServiceDependencies) {}

  private get adapter() {
    return this.deps.adapter
  }

  private get config() {
    return this.deps.config
  }

  private exportSecret(): string {
    const name = this.config.secrets.exportSigningEnv
    const value = process.env[name]
    if (!value) throw new AuthError(AUTH_ERRORS.SECRET_MISSING, {env: name})
    return value
  }

  // -------------------------------------------------------------------------
  // Legal documents and consent
  // -------------------------------------------------------------------------

  async publishDocument(actorId: string, input: PublishDocumentInput, ctx: Record<string, any> = {}): Promise<AuthLegalDocument> {
    await assertCapability(this.deps, "privacy")
    if (!input.type || !input.version || !input.title || !input.body) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "document"})
    }
    const existing = await this.adapter.legalDocuments.findOne({
      type: input.type,
      version: input.version,
      language: input.language ?? "fr",
      ...(input.tenantId !== undefined ? {tenantId: input.tenantId} : {}),
    })
    const previous = await this.adapter.legalDocuments.findMany({
      type: input.type,
      ...(input.tenantId !== undefined ? {tenantId: input.tenantId} : {}),
      isCurrent: true,
    })
    return this.adapter.transaction(async () => {
      for (const document of previous) {
        await this.adapter.legalDocuments.update(document.id, {isCurrent: false})
      }
      const document = existing
        ? await this.adapter.legalDocuments.update(existing.id, {
          title: input.title,
          body: input.body,
          effectiveAt: input.effectiveAt ?? iso(this.deps.now()),
          isCurrent: true,
          hash: sha256(`${input.type}:${input.version}:${input.body}`),
          mandatoryPurposes: input.mandatoryPurposes ?? ["terms", "privacy"],
        })
        : await this.adapter.legalDocuments.create({
          type: input.type,
          version: input.version,
          language: input.language ?? "fr",
          title: input.title,
          body: input.body,
          effectiveAt: input.effectiveAt ?? iso(this.deps.now()),
          isCurrent: true,
          hash: sha256(`${input.type}:${input.version}:${input.body}`),
          tenantId: input.tenantId ?? null,
          mandatoryPurposes: input.mandatoryPurposes ?? ["terms", "privacy"],
        })
      await recordAudit(this.deps, {
        type: "privacy.document.published",
        actorId,
        tenantId: input.tenantId ?? undefined,
        metadata: {documentId: document!.id, type: input.type, version: input.version},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.PrivacyDocumentPublished, {
        documentId: document!.id,
        type: input.type,
        version: input.version,
      }, {actorId, tenantId: input.tenantId ?? undefined, correlationId: ctx.requestId})
      return document!
    })
  }

  async currentDocuments(tenantId?: string | null): Promise<AuthLegalDocument[]> {
    return this.adapter.legalDocuments.findMany(
      {isCurrent: true, ...(tenantId !== undefined ? {tenantId} : {})},
      {orderBy: "type"},
    )
  }

  async document(type: string, version: string, language = "fr", tenantId?: string | null): Promise<AuthLegalDocument> {
    const document = await this.adapter.legalDocuments.findOne({
      type,
      version,
      language,
      ...(tenantId !== undefined ? {tenantId} : {}),
    })
    if (!document) throw new AuthError(AUTH_ERRORS.DOCUMENT_UNPUBLISHED)
    return document
  }

  async consentStatus(userId: string, tenantId?: string | null): Promise<Array<{document: AuthLegalDocument; consent: AuthConsent | null; revocable: boolean}>> {
    const documents = await this.currentDocuments(tenantId)
    const output: Array<{document: AuthLegalDocument; consent: AuthConsent | null; revocable: boolean}> = []
    for (const document of documents) {
      const consents = await this.adapter.consents.findMany({userId, documentId: document.id}, {orderBy: "decidedAt", order: "desc"})
      const consent = consents[0] ?? null
      const mandatory = new Set(document.mandatoryPurposes ?? ["terms", "privacy"])
      output.push({
        document,
        consent,
        revocable: !mandatory.has(consent?.purpose ?? "privacy"),
      })
    }
    return output
  }

  async acceptConsent(userId: string, input: ConsentInput, ctx: RequestContext = {}): Promise<AuthConsent> {
    await assertCapability(this.deps, "privacy")
    const document = await this.adapter.legalDocuments.findById(input.documentId)
    if (!document || !document.isCurrent || Date.parse(document.effectiveAt) > this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.DOCUMENT_UNPUBLISHED)
    }
    if (!input.purpose) throw new AuthError(AUTH_ERRORS.CONSENT_REQUIRED)
    const existing = await this.adapter.consents.findOne({
      userId,
      documentId: document.id,
      purpose: input.purpose,
      tenantId: document.tenantId ?? null,
    })
    const now = iso(this.deps.now())
    const proof = {
      proofIp: ctx.ip ?? null,
      proofDevice: ctx.deviceId ?? null,
      proofUserAgent: ctx.userAgent ?? null,
    }
    const consent = existing
      ? await this.adapter.consents.update(existing.id, {
        decision: "accepted",
        revokedAt: null,
        ...proof,
        // The original proof is preserved when the same version is accepted
        // again: re-acceptance is idempotent.
        decidedAt: existing.decision === "accepted" ? existing.decidedAt : now,
      })
      : await this.adapter.consents.create({
        userId,
        documentId: document.id,
        purpose: input.purpose,
        decision: "accepted",
        decidedAt: now,
        revokedAt: null,
        tenantId: document.tenantId ?? null,
        ...proof,
      })
    await recordAudit(this.deps, {
      type: "privacy.consent.accepted",
      actorId: userId,
      tenantId: document.tenantId ?? undefined,
      metadata: {documentId: document.id, purpose: input.purpose, version: document.version},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyConsentAccepted, {
      userId,
      documentId: document.id,
      purpose: input.purpose,
    }, {actorId: userId, tenantId: document.tenantId ?? undefined, correlationId: ctx.requestId})
    return consent!
  }

  async revokeConsent(userId: string, purpose: string, ctx: RequestContext = {}): Promise<AuthConsent> {
    await assertCapability(this.deps, "privacy")
    const consent = await this.adapter.consents.findOne({userId, purpose, decision: "accepted", tenantId: null})
      ?? await this.adapter.consents.findOne({userId, purpose, decision: "accepted"})
    if (!consent) throw new AuthError(AUTH_ERRORS.CONSENT_REQUIRED)
    const document = await this.adapter.legalDocuments.findById(consent.documentId)
    const mandatory = new Set(document?.mandatoryPurposes ?? ["terms", "privacy"])
    if (mandatory.has(purpose)) {
      throw new AuthError(AUTH_ERRORS.CONSENT_MANDATORY, {purpose})
    }
    const updated = await this.adapter.consents.update(consent.id, {
      decision: "revoked" as ConsentDecision,
      revokedAt: iso(this.deps.now()),
    })
    await recordAudit(this.deps, {
      type: "privacy.consent.revoked",
      actorId: userId,
      tenantId: consent.tenantId ?? undefined,
      metadata: {documentId: consent.documentId, purpose},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyConsentRevoked, {
      userId,
      documentId: consent.documentId,
      purpose,
    }, {actorId: userId, tenantId: consent.tenantId ?? undefined, correlationId: ctx.requestId})
    await this.notifications?.security((await this.adapter.users.findById(userId))!, "consent.revoked", ctx as any)
    return updated!
  }

  // -------------------------------------------------------------------------
  // GDPR requests
  // -------------------------------------------------------------------------

  private reference(type: PrivacyRequestType): string {
    return `${type.toUpperCase()}-${new Date(this.deps.now()).getUTCFullYear()}-${randomToken(8).replace(/[^a-zA-Z0-9]/g, "").slice(0, 10).toUpperCase()}`
  }

  async requestExport(userId: string, options: {idempotencyKey?: string} = {}, ctx: RequestContext = {}): Promise<AuthPrivacyRequest & {downloadToken?: string}> {
    await assertCapability(this.deps, "privacy")
    const existing = options.idempotencyKey
      ? await this.adapter.privacyRequests.findOne({userId, idempotencyKey: options.idempotencyKey})
      : null
    if (existing) return existing as AuthPrivacyRequest & {downloadToken?: string}
    const request = await this.adapter.privacyRequests.create({
      reference: this.reference("export"),
      userId,
      type: "export",
      status: "pending",
      dueAt: addSeconds(this.deps.now(), 5 * 24 * 3600),
      reason: null,
      result: null,
      tenantId: (await this.adapter.users.findById(userId))?.lastOrganizationId ?? null,
      idempotencyKey: options.idempotencyKey ?? null,
    })
    await this.addRequestEvent(request.id, "created", "Demande d'export créée", userId)
    await recordAudit(this.deps, {
      type: "privacy.request.created",
      actorId: userId,
      tenantId: request.tenantId ?? undefined,
      metadata: {requestId: request.id, reference: request.reference, type: "export"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyRequestCreated, {
      requestId: request.id,
      userId,
      type: "export",
      reference: request.reference,
    }, {actorId: userId, tenantId: request.tenantId ?? undefined, correlationId: ctx.requestId})

    if (await this.queueEnabled()) {
      const queue = QueueManager.current.service("auth-privacy")
      await queue.add("privacy-export", {
        requestId: request.id,
        tenantId: request.tenantId ?? null,
      }, {
        jobId: `export:${request.id}`,
        deduplicationId: `export:${request.id}`,
        attempts: 3,
      })
    } else {
      return this.executeExport(request.id, ctx) as Promise<AuthPrivacyRequest & {downloadToken?: string}>
    }
    return request as AuthPrivacyRequest & {downloadToken?: string}
  }

  async executeExport(requestId: string, ctx: RequestContext = {}): Promise<AuthPrivacyRequest & {downloadToken?: string}> {
    const request = await this.adapter.privacyRequests.findById(requestId)
    if (!request) throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID)
    if (request.status === "completed" && request.result?.downloadToken) {
      return {...request, downloadToken: request.result.downloadToken as string}
    }
    const user = await this.adapter.users.findById(request.userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    const preferences = this.preferences ? await this.preferences.export(user.id, request.tenantId) : {}
    const consents = await this.adapter.consents.findMany({userId: user.id})
    const organizations = this.organizations ? await this.organizations.listForUser(user.id) : []
    const sessions = await this.adapter.sessions.findMany({userId: user.id})
    const data = {
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        phone: user.phone,
        status: user.status,
        createdAt: user.createdAt,
        profile: user.profile,
      },
      preferences,
      consents: consents.map(consent => ({
        documentId: consent.documentId,
        purpose: consent.purpose,
        decision: consent.decision,
        decidedAt: consent.decidedAt,
        revokedAt: consent.revokedAt,
      })),
      organizations,
      sessions: sessions.map(session => ({
        id: session.id,
        createdAt: session.createdAt,
        lastSeenAt: session.lastSeenAt,
        network: session.network,
        userAgent: session.userAgent,
      })),
    }
    const expiresAt = addSeconds(this.deps.now(), this.config.privacy.exportTtlSeconds)
    const payload = base64UrlEncode(JSON.stringify({requestId: request.id, userId: user.id, expiresAt}))
    const token = `${payload}.${signValue(payload, this.exportSecret())}`
    const result = {
      expiresAt,
      downloadToken: token,
      data,
      generatedAt: iso(this.deps.now()),
    }
    const updated = await this.adapter.privacyRequests.update(request.id, {
      status: "completed",
      result,
    })
    await this.addRequestEvent(request.id, "completed", "Export généré", request.userId)
    await recordAudit(this.deps, {
      type: "privacy.request.completed",
      actorId: request.userId,
      tenantId: request.tenantId ?? undefined,
      metadata: {requestId: request.id, type: "export"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyExportReady, {
      requestId: request.id,
      userId: user.id,
      expiresAt,
    }, {actorId: user.id, tenantId: request.tenantId ?? undefined, correlationId: ctx.requestId})
    if (this.notifications) await this.notifications.security(user, "export.ready", ctx as any)
    return {...updated!, downloadToken: token}
  }

  async downloadExport(token: string, ctx: RequestContext = {}): Promise<{document: Record<string, unknown>}> {
    const [payload, signature] = token.split(".")
    if (!payload || !signature || !verifySignedValue(payload, signature, this.exportSecret())) {
      throw new AuthError(AUTH_ERRORS.EXPORT_TOKEN_INVALID)
    }
    let decoded: {requestId: string; userId: string; expiresAt: string}
    try {
      decoded = JSON.parse(base64UrlDecode(payload).toString("utf8"))
    } catch {
      throw new AuthError(AUTH_ERRORS.EXPORT_TOKEN_INVALID)
    }
    if (Date.parse(decoded.expiresAt) <= this.deps.now()) throw new AuthError(AUTH_ERRORS.EXPORT_TOKEN_INVALID)
    const request = await this.adapter.privacyRequests.findById(decoded.requestId)
    if (!request || request.userId !== decoded.userId || request.status !== "completed") {
      throw new AuthError(AUTH_ERRORS.EXPORT_TOKEN_INVALID)
    }
    await recordAudit(this.deps, {
      type: "privacy.export.downloaded",
      actorId: decoded.userId,
      metadata: {requestId: request.id},
    }, ctx)
    return {document: {reference: request.reference, ...(request.result ?? {})}}
  }

  async requestDeletion(userId: string, reason?: string, options: {idempotencyKey?: string} = {}, ctx: RequestContext = {}): Promise<AuthPrivacyRequest> {
    await assertCapability(this.deps, "privacy")
    const existing = options.idempotencyKey
      ? await this.adapter.privacyRequests.findOne({userId, idempotencyKey: options.idempotencyKey})
      : await this.adapter.privacyRequests.findOne({userId, type: "deletion", status: "pending"})
    if (existing) return existing
    const dueAt = addSeconds(this.deps.now(), this.config.privacy.graceDays * 24 * 3600)
    const request = await this.adapter.privacyRequests.create({
      reference: this.reference("deletion"),
      userId,
      type: "deletion",
      status: "pending",
      dueAt,
      reason: reason ?? null,
      result: null,
      tenantId: (await this.adapter.users.findById(userId))?.lastOrganizationId ?? null,
      idempotencyKey: options.idempotencyKey ?? null,
    })
    await this.addRequestEvent(request.id, "created", "Demande de suppression créée", userId)
    await recordAudit(this.deps, {
      type: "privacy.deletion.scheduled",
      actorId: userId,
      metadata: {requestId: request.id, dueAt},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyDeletionScheduled, {
      requestId: request.id,
      userId,
      dueAt,
    }, {actorId: userId, tenantId: request.tenantId ?? undefined, correlationId: ctx.requestId})
    const user = await this.adapter.users.findById(userId)
    if (user && this.notifications) await this.notifications.security(user, "deletion.scheduled", ctx as any)
    return request
  }

  async cancelRequest(userId: string, requestId: string, ctx: RequestContext = {}): Promise<AuthPrivacyRequest> {
    const request = await this.adapter.privacyRequests.findById(requestId)
    if (!request || request.userId !== userId) throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID)
    if (!["pending", "in_progress"].includes(request.status)) {
      throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID, {hint: "Cette demande ne peut plus être annulée."})
    }
    if (request.type === "deletion" && Date.parse(request.dueAt) <= this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID, {hint: "La suppression est irréversible après l'échéance."})
    }
    const updated = await this.adapter.privacyRequests.update(request.id, {status: "cancelled"})
    await this.addRequestEvent(request.id, "cancelled", "Demande annulée", userId)
    await recordAudit(this.deps, {
      type: "privacy.request.cancelled",
      actorId: userId,
      metadata: {requestId},
    }, ctx)
    return updated!
  }

  async executeDeletion(requestId: string, options: {force?: boolean} = {}, ctx: RequestContext = {}): Promise<AuthPrivacyRequest> {
    const request = await this.adapter.privacyRequests.findById(requestId)
    if (!request) throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID)
    if (request.status === "completed") return request
    if (request.type !== "deletion") throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID)
    if (!options.force && Date.parse(request.dueAt) > this.deps.now()) {
      throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID, {hint: "Le délai de grâce n'est pas écoulé."})
    }
    const user = await this.adapter.users.findById(request.userId)
    if (!user) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    await this.identity.revokeAllSessions(user.id, undefined, ctx)
    const anonymizedEmail = `deleted+${request.reference.toLowerCase()}@invalid.local`
    await this.adapter.transaction(async () => {
      const credentials = await this.adapter.credentials.findMany({userId: user.id})
      for (const credential of credentials) {
        await this.adapter.credentials.update(credential.id, {status: "revoked"})
      }
      const memberships = await this.adapter.memberships.findMany({userId: user.id, status: "active"})
      for (const membership of memberships) {
        await this.adapter.memberships.update(membership.id, {status: "removed"})
      }
      const preferences = await this.adapter.userPreferences.findMany({userId: user.id})
      for (const preference of preferences) {
        await this.adapter.userPreferences.update(preference.id, {status: "deleted"})
      }
      await this.adapter.users.update(user.id, {
        email: anonymizedEmail,
        username: null,
        phone: null,
        profile: null,
        status: "deleted",
        deletedAt: iso(this.deps.now()),
        metadata: {anonymized: true, deletionReference: request.reference},
      })
      await this.adapter.privacyRequests.update(request.id, {
        status: "completed",
        result: {
          executedAt: iso(this.deps.now()),
          mode: "anonymization",
          reference: request.reference,
        },
      })
    })
    await this.addRequestEvent(request.id, "completed", "Suppression exécutée", request.userId)
    await recordAudit(this.deps, {
      type: "privacy.deletion.executed",
      actorId: request.userId,
      metadata: {requestId, mode: "anonymization"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.PrivacyDeletionExecuted, {
      requestId,
      userId: request.userId,
      mode: "anonymization",
    }, {actorId: request.userId, correlationId: ctx.requestId})
    return (await this.adapter.privacyRequests.findById(request.id))!
  }

  private async addRequestEvent(requestId: string, type: string, comment: string, actorId?: string): Promise<void> {
    await this.adapter.privacyRequestEvents.create({
      requestId,
      type,
      comment,
      actorId: actorId ?? null,
      occurredAt: iso(this.deps.now()),
    })
  }

  async requests(userId: string): Promise<AuthPrivacyRequest[]> {
    return this.adapter.privacyRequests.findMany(
      {userId},
      {orderBy: "createdAt", order: "desc"},
    )
  }

  async requestDetail(userId: string, requestId: string): Promise<AuthPrivacyRequest & {events: unknown[]}> {
    const request = await this.adapter.privacyRequests.findById(requestId)
    if (!request || request.userId !== userId) throw new AuthError(AUTH_ERRORS.PRIVACY_REQUEST_INVALID)
    const events = await this.adapter.privacyRequestEvents.findMany(
      {requestId},
      {orderBy: "occurredAt"},
    )
    return {...request, events}
  }

  async processDueDeletions(ctx: RequestContext = {}): Promise<number> {
    const due = await this.adapter.privacyRequests.findMany({type: "deletion", status: "pending"})
    let executed = 0
    for (const request of due) {
      if (Date.parse(request.dueAt) <= this.deps.now()) {
        await this.executeDeletion(request.id, {}, ctx)
        executed += 1
      }
    }
    return executed
  }

  // -------------------------------------------------------------------------
  // Retention and audit
  // -------------------------------------------------------------------------

  async upsertRetentionPolicy(actorId: string, input: {category: string; durationDays: number; legalBasis?: string; tenantId?: string | null}, ctx: Record<string, any> = {}): Promise<AuthRetentionPolicy> {
    if (input.durationDays < 1) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "durationDays"})
    const existing = await this.adapter.retentionPolicies.findOne({
      category: input.category,
      tenantId: input.tenantId ?? null,
    })
    const policy = existing
      ? await this.adapter.retentionPolicies.update(existing.id, {
        durationDays: input.durationDays,
        legalBasis: input.legalBasis ?? null,
      })
      : await this.adapter.retentionPolicies.create({
        category: input.category,
        durationDays: input.durationDays,
        legalBasis: input.legalBasis ?? null,
        status: "active",
        tenantId: input.tenantId ?? null,
      })
    await recordAudit(this.deps, {
      type: "privacy.retention.updated",
      actorId,
      tenantId: input.tenantId ?? undefined,
      metadata: {category: input.category, durationDays: input.durationDays},
    }, ctx)
    return policy!
  }

  async retentionPolicies(tenantId?: string | null): Promise<AuthRetentionPolicy[]> {
    return this.adapter.retentionPolicies.findMany(tenantId !== undefined ? {tenantId} : undefined)
  }

  async purgeRetention(ctx: RequestContext = {}): Promise<Record<string, number>> {
    const policies = await this.adapter.retentionPolicies.findMany({status: "active"})
    const defaults = this.config.privacy.retention
    const now = this.deps.now()
    const cutoff = (category: string) => {
      const configured = policies.find(policy => policy.category === category)
      const days = configured?.durationDays ?? defaults.find(item => item.category === category)?.days ?? 365
      return now - days * 24 * 3600 * 1000
    }
    const counts: Record<string, number> = {}
    const auditCutoff = cutoff("audit")
    for (const event of await this.adapter.auditEvents.findMany()) {
      if (Date.parse(event.occurredAt) < auditCutoff) {
        await this.adapter.auditEvents.delete(event.id)
        counts.audit = (counts.audit ?? 0) + 1
      }
    }
    const activityCutoff = cutoff("activity")
    for (const activity of await this.adapter.activities.findMany()) {
      if (Date.parse(activity.occurredAt) < activityCutoff) {
        await this.adapter.activities.delete(activity.id)
        counts.activity = (counts.activity ?? 0) + 1
      }
    }
    const sessionCutoff = cutoff("session")
    for (const session of await this.adapter.sessions.findMany()) {
      if (Date.parse(session.expiresAt) < sessionCutoff) {
        await this.adapter.sessions.delete(session.id)
        counts.session = (counts.session ?? 0) + 1
      }
    }
    await recordAudit(this.deps, {
      type: "privacy.retention.purged",
      metadata: counts,
    }, ctx)
    return counts
  }

  async auditEvents(query: AuditQuery = {}): Promise<Page<any>> {
    const {limit, offset} = pageBounds(query.limit, query.offset)
    const where: Record<string, unknown> = {}
    if (query.actorId) where.actorId = query.actorId
    if (query.tenantId !== undefined) where.tenantId = query.tenantId
    if (query.type) where.type = query.type
    const events = await this.adapter.auditEvents.findMany(where as any, {orderBy: "occurredAt", order: "desc"})
    const filtered = events.filter(event => {
      if (query.from && Date.parse(event.occurredAt) < Date.parse(query.from)) return false
      if (query.to && Date.parse(event.occurredAt) > Date.parse(query.to)) return false
      return true
    })
    return {
      items: filtered.slice(offset, offset + limit).map(event => ({
        ...event,
        metadata: sanitizeMetadata(event.metadata),
      })),
      total: filtered.length,
      limit,
      offset,
    }
  }

  async activities(query: ActivityQuery = {}): Promise<Page<any>> {
    const {limit, offset} = pageBounds(query.limit, query.offset)
    const where: Record<string, unknown> = {}
    if (query.userId) where.userId = query.userId
    if (query.tenantId !== undefined) where.tenantId = query.tenantId
    if (query.module) where.module = query.module
    const events = await this.adapter.activities.findMany(where as any, {orderBy: "occurredAt", order: "desc"})
    const filtered = events.filter(event => {
      if (query.from && Date.parse(event.occurredAt) < Date.parse(query.from)) return false
      if (query.to && Date.parse(event.occurredAt) > Date.parse(query.to)) return false
      return true
    })
    return {
      items: filtered.slice(offset, offset + limit),
      total: filtered.length,
      limit,
      offset,
    }
  }

  async recordAuthDecision(payload: {
    requestId?: string
    strategy: string
    decision: string
    reason?: string
    principalId?: string
    sessionId?: string
  }, ctx: RequestContext = {}): Promise<void> {
    await recordAudit(this.deps, {
      type: payload.decision === "failed" ? "auth.request.denied" : "auth.request.allowed",
      actorId: payload.principalId,
      result: payload.decision === "failed" ? "failure" : "success",
      correlationId: payload.requestId,
      metadata: {
        strategy: payload.strategy,
        decision: payload.decision,
        reason: payload.reason,
        sessionId: payload.sessionId,
      },
    }, ctx)
  }

  async securityNotificationsFor(userId: string): Promise<unknown[]> {
    return this.adapter.securityNotifications.findMany(
      {recipientId: userId},
      {orderBy: "createdAt", order: "desc"},
    )
  }

  private async queueEnabled(): Promise<boolean> {
    try {
      await QueueManager.current.configureFromProject()
      return QueueManager.current.enabled
    } catch {
      return false
    }
  }
}
