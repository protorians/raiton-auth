import type {
  AuthApiKey,
  AuthInvitation,
  AuthMembership,
  AuthOrganization,
  AuthUser,
  OrganizationView,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {
  addSeconds,
  assertCapability,
  identifierHash,
  iso,
  normalizeEmail,
  recordActivity,
  recordAudit,
  type ServiceDependencies,
} from "./support.ts"
import {randomId, randomToken, sha256} from "../utils/crypto.ts"
import {AUTH_EVENTS} from "../events.ts"
import type {AccessControlService} from "./access-control.ts"
import type {NotificationService} from "./notifications.ts"

export interface CreateOrganizationInput {
  name: string
  description?: string
  code?: string
  country?: string
  logoUrl?: string
}

export interface MemberFilter {
  organizationId: string
  status?: string
  limit?: number
  offset?: number
}

export class OrganizationService {
  accessControl?: AccessControlService
  notifications?: NotificationService

  constructor(private readonly deps: ServiceDependencies) {}

  private get adapter() {
    return this.deps.adapter
  }

  private get config() {
    return this.deps.config
  }

  async ensureRoot(ownerId: string, ctx: Record<string, any> = {}): Promise<AuthOrganization> {
    await assertCapability(this.deps, "organizations")
    const existing = await this.adapter.organizations.findOne({rootId: null as any, parentId: null as any})
      ?? (await this.adapter.organizations.findMany()).find(org => !org.parentId && !org.deletedAt)
    if (existing) return existing
    const now = this.deps.now()
    const organization = await this.adapter.organizations.create({
      parentId: null,
      rootId: null,
      name: this.config.tenant.defaultOrganizationName,
      description: "Organisation racine",
      code: null,
      country: null,
      logoUrl: null,
      ownerId,
      status: "active",
      capabilities: {},
    })
    await this.adapter.organizations.update(organization.id, {rootId: organization.id})
    await this.adapter.memberships.create({
      userId: ownerId,
      organizationId: organization.id,
      isFounder: true,
      status: "active",
      quota: null,
      joinedAt: iso(now),
    })
    await this.accessControl?.seedDefaultRoles(organization.id)
    const founderRole = await this.accessControl?.founderRole(organization.id)
    if (founderRole) await this.accessControl?.assignRole(ownerId, founderRole.id, organization.id, ctx)
    return (await this.adapter.organizations.findById(organization.id))!
  }

  async createForUser(user: AuthUser, ctx: Record<string, any> = {}): Promise<{id: string}> {
    const root = await this.ensureRoot(user.id, ctx)
    const existing = await this.adapter.memberships.findOne({
      userId: user.id,
      organizationId: root.id,
      status: "active",
    })
    if (existing) return root
    return this.create(user.id, {
      name: `${user.username ?? user.email ?? "Utilisateur"} — espace personnel`,
    }, ctx)
  }

  async create(actorId: string, input: CreateOrganizationInput, ctx: Record<string, any> = {}): Promise<OrganizationView> {
    await assertCapability(this.deps, "organizations")
    if (!input.name?.trim()) throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "name"})
    if (input.code) {
      const existing = await this.adapter.organizations.findOne({code: input.code})
      if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {field: "code"})
    }
    const root = await this.ensureRoot(actorId, ctx)
    return this.adapter.transaction(async () => {
      const organization = await this.adapter.organizations.create({
        parentId: root.id,
        rootId: root.id,
        name: input.name.trim(),
        description: input.description ?? null,
        code: input.code ?? null,
        country: input.country ?? null,
        logoUrl: input.logoUrl ?? null,
        ownerId: actorId,
        status: "active",
        capabilities: {},
      })
      await this.adapter.memberships.create({
        userId: actorId,
        organizationId: organization.id,
        isFounder: true,
        status: "active",
        quota: null,
        joinedAt: iso(this.deps.now()),
      })
      await this.accessControl?.seedDefaultRoles(organization.id)
      const founderRole = await this.accessControl?.founderRole(organization.id)
      if (founderRole) await this.accessControl?.assignRole(actorId, founderRole.id, organization.id, ctx)
      await this.adapter.users.update(actorId, {lastOrganizationId: organization.id})
      await recordAudit(this.deps, {
        type: "auth.organization.created",
        actorId,
        tenantId: organization.id,
        metadata: {name: organization.name},
      }, ctx)
      await recordActivity(this.deps, {
        userId: actorId,
        tenantId: organization.id,
        action: "organization.created",
        module: "organizations",
        description: organization.name,
      })
      return this.view(organization, true, founderRole?.name ?? null)
    })
  }

  async listForUser(userId: string): Promise<OrganizationView[]> {
    await assertCapability(this.deps, "organizations")
    const user = await this.adapter.users.findById(userId)
    const memberships = await this.adapter.memberships.findMany({userId, status: "active"})
    const views: OrganizationView[] = []
    for (const membership of memberships) {
      const organization = await this.adapter.organizations.findById(membership.organizationId)
      if (!organization || organization.deletedAt || organization.status !== "active") continue
      const role = await this.accessControl?.primaryRole(userId, organization.id)
      views.push(this.view(organization, membership.isFounder, role?.name ?? null, user?.lastOrganizationId ?? null))
    }
    return views.sort((left, right) => Number(right.isFounder) - Number(left.isFounder) || left.name.localeCompare(right.name))
  }

  async resolveAccess(userId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<{
    organization: AuthOrganization
    membership: AuthMembership
    scope: "SELF" | "GROUP"
    roleOrganizationId: string
  }> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt || organization.status !== "active") {
      throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    }
    const direct = await this.adapter.memberships.findOne({userId, organizationId, status: "active"})
    if (direct) {
      return {organization, membership: direct, scope: "SELF", roleOrganizationId: organizationId}
    }
    if (!this.config.tenant.allowGroupAccess) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const rootId = organization.rootId ?? organization.id
    if (rootId === organizationId) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const parent = await this.adapter.memberships.findOne({userId, organizationId: rootId, status: "active"})
    if (!parent) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    await recordAudit(this.deps, {
      type: "auth.tenant.group-access",
      actorId: userId,
      tenantId: organizationId,
      metadata: {rootId, scope: "GROUP"},
    }, ctx)
    return {organization, membership: parent, scope: "GROUP", roleOrganizationId: rootId}
  }

  async current(userId: string, organizationId: string): Promise<OrganizationView> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt || organization.status !== "active") {
      throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    }
    const membership = await this.adapter.memberships.findOne({
      userId,
      organizationId,
      status: "active",
    })
    if (!membership) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const role = await this.accessControl?.primaryRole(userId, organizationId)
    return this.view(organization, membership.isFounder, role?.name ?? null)
  }

  async update(actorId: string, organizationId: string, patch: Partial<CreateOrganizationInput>, ctx: Record<string, any> = {}): Promise<OrganizationView> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    if (patch.code && patch.code !== organization.code) {
      const existing = await this.adapter.organizations.findOne({code: patch.code})
      if (existing && existing.id !== organizationId) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {field: "code"})
    }
    const updated = await this.adapter.organizations.update(organizationId, {
      ...(patch.name !== undefined ? {name: patch.name.trim()} : {}),
      ...(patch.description !== undefined ? {description: patch.description} : {}),
      ...(patch.code !== undefined ? {code: patch.code} : {}),
      ...(patch.country !== undefined ? {country: patch.country} : {}),
      ...(patch.logoUrl !== undefined ? {logoUrl: patch.logoUrl} : {}),
    })
    await recordAudit(this.deps, {
      type: "auth.organization.updated",
      actorId,
      tenantId: organizationId,
      metadata: {fields: Object.keys(patch)},
    }, ctx)
    const membership = await this.adapter.memberships.findOne({userId: actorId, organizationId, status: "active"})
    return this.view(updated!, membership?.isFounder ?? false, null)
  }

  async softDelete(actorId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<void> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    if (organization.ownerId !== actorId) {
      throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED, {hint: "Seul le propriétaire peut supprimer l'organisation."})
    }
    await this.adapter.organizations.update(organizationId, {
      status: "deleted",
      deletedAt: iso(this.deps.now()),
    })
    await recordAudit(this.deps, {
      type: "auth.organization.deleted",
      actorId,
      tenantId: organizationId,
    }, ctx)
  }

  async switchOrganization(userId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<OrganizationView> {
    const view = await this.current(userId, organizationId)
    const user = await this.adapter.users.findById(userId)
    const previous = user?.lastOrganizationId ?? null
    await this.adapter.users.update(userId, {lastOrganizationId: organizationId})
    await recordAudit(this.deps, {
      type: "auth.tenant.changed",
      actorId: userId,
      tenantId: organizationId,
      metadata: {previousOrganizationId: previous},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthTenantChanged, {
      userId,
      organizationId,
      previousOrganizationId: previous ?? undefined,
    }, {actorId: userId, tenantId: organizationId, correlationId: ctx.requestId})
    return view
  }

  async listMembers(organizationId: string, filter: Partial<MemberFilter> = {}): Promise<{items: any[]; total: number; limit: number; offset: number}> {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50))
    const offset = Math.max(0, filter.offset ?? 0)
    const memberships = await this.adapter.memberships.findMany({organizationId})
    const filtered = memberships.filter(membership => !filter.status || membership.status === filter.status)
    const items: any[] = []
    for (const membership of filtered.slice(offset, offset + limit)) {
      const user = await this.adapter.users.findById(membership.userId)
      if (!user) continue
      const role = await this.accessControl?.primaryRole(user.id, organizationId)
      items.push({
        userId: user.id,
        email: user.email,
        username: user.username,
        status: membership.status,
        isFounder: membership.isFounder,
        role: role ? {id: role.id, name: role.name, level: role.level} : null,
        joinedAt: membership.joinedAt,
      })
    }
    return {items, total: filtered.length, limit, offset}
  }

  async addMember(actorId: string, organizationId: string, userId: string, roleId?: string, ctx: Record<string, any> = {}): Promise<AuthMembership> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const user = await this.adapter.users.findById(userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    return this.adapter.transaction(async () => {
      const existing = await this.adapter.memberships.findOne({userId, organizationId})
      const membership = existing
        ? (await this.adapter.memberships.update(existing.id, {status: "active"}))!
        : await this.adapter.memberships.create({
          userId,
          organizationId,
          isFounder: false,
          status: "active",
          quota: null,
          joinedAt: iso(this.deps.now()),
        })
      if (roleId) await this.accessControl?.assignRole(userId, roleId, organizationId, ctx)
      await recordAudit(this.deps, {
        type: "auth.membership.added",
        actorId,
        tenantId: organizationId,
        metadata: {userId},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthMembershipChanged, {
        userId,
        organizationId,
        action: existing ? "reactivated" : "added",
      }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
      return membership
    })
  }

  async removeMember(actorId: string, organizationId: string, userId: string, ctx: Record<string, any> = {}): Promise<void> {
    const membership = await this.adapter.memberships.findOne({userId, organizationId, status: "active"})
    if (!membership) throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED)
    if (membership.isFounder) {
      throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED, {
        hint: "Transférez la propriété avant de retirer le fondateur.",
      })
    }
    const admin = await this.accessControl?.isAdministrator(userId, organizationId)
    if (admin) {
      const admins = await this.accessControl?.administratorCount(organizationId) ?? 0
      if (admins <= 1) {
        throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED, {
          reason: "last-administrator",
          hint: "Nommez un autre administrateur avant ce retrait.",
        })
      }
    }
    await this.adapter.memberships.update(membership.id, {status: "removed"})
    await this.accessControl?.revokeAllRoles(userId, organizationId)
    await recordAudit(this.deps, {
      type: "auth.membership.removed",
      actorId,
      tenantId: organizationId,
      metadata: {userId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthMembershipChanged, {
      userId,
      organizationId,
      action: "removed",
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
  }

  async leave(organizationId: string, userId: string, ctx: Record<string, any> = {}): Promise<void> {
    await this.removeMember(userId, organizationId, userId, ctx)
  }

  async transferOwnership(actorId: string, organizationId: string, newOwnerId: string, ctx: Record<string, any> = {}): Promise<void> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    if (organization.ownerId !== actorId) throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED)
    const target = await this.adapter.memberships.findOne({userId: newOwnerId, organizationId, status: "active"})
    if (!target) throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED)
    await this.adapter.transaction(async () => {
      for (const membership of await this.adapter.memberships.findMany({organizationId, isFounder: true})) {
        await this.adapter.memberships.update(membership.id, {isFounder: false})
      }
      await this.adapter.memberships.update(target.id, {isFounder: true})
      await this.adapter.organizations.update(organizationId, {ownerId: newOwnerId})
      const founderRole = await this.accessControl?.founderRole(organizationId)
      if (founderRole) await this.accessControl?.assignRole(newOwnerId, founderRole.id, organizationId, ctx)
    })
    await recordAudit(this.deps, {
      type: "auth.organization.ownership.transferred",
      actorId,
      tenantId: organizationId,
      metadata: {newOwnerId},
    }, ctx)
  }

  async invite(actorId: string, organizationId: string, target: string, roleId?: string, ctx: Record<string, any> = {}): Promise<{invitation: AuthInvitation; token: string}> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const targetIdentifier = target.includes("@") ? normalizeEmail(target) : target.trim()
    const active = await this.adapter.invitations.findOne({
      organizationId,
      targetIdentifier,
      status: "pending",
    })
    if (active) {
      // Idempotent while the invitation is still valid: rotate the token and
      // extend the deadline instead of creating a duplicate row.
      const token = randomToken(32)
      const invitation = (await this.adapter.invitations.update(active.id, {
        tokenHash: sha256(token),
        expiresAt: addSeconds(this.deps.now(), 7 * 24 * 3600),
      }))!
      await this.dispatchInvitation(organization, invitation, token, ctx)
      return {invitation, token}
    }
    const token = randomToken(32)
    const invitation = await this.adapter.invitations.create({
      organizationId,
      inviterId: actorId,
      targetIdentifier,
      roleId: roleId ?? null,
      tokenHash: sha256(token),
      expiresAt: addSeconds(this.deps.now(), 7 * 24 * 3600),
      status: "pending",
      acceptedAt: null,
    })
    await recordAudit(this.deps, {
      type: "auth.invitation.created",
      actorId,
      tenantId: organizationId,
      metadata: {targetHash: identifierHash(targetIdentifier)},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthInvitationCreated, {
      invitationId: invitation.id,
      organizationId,
      targetHash: identifierHash(targetIdentifier),
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    await this.dispatchInvitation(organization, invitation, token, ctx)
    return {invitation, token}
  }

  private async dispatchInvitation(organization: AuthOrganization, invitation: AuthInvitation, token: string, ctx: Record<string, any>): Promise<void> {
    const notification = this.notifications
    if (!notification) return
    try {
      await notification.invitation(organization, invitation, token, ctx)
    } catch (error) {
      // The invitation remains valid and resendable; the failure is audited.
      await recordAudit(this.deps, {
        type: "auth.invitation.delivery.failed",
        result: "failure",
        tenantId: organization.id,
        metadata: {invitationId: invitation.id, message: (error as any)?.message},
      }, ctx)
      throw error
    }
  }

  async listInvitations(organizationId: string): Promise<AuthInvitation[]> {
    return this.adapter.invitations.findMany({organizationId}, {orderBy: "createdAt", order: "desc"})
  }

  async revokeInvitation(actorId: string, organizationId: string, invitationId: string, ctx: Record<string, any> = {}): Promise<void> {
    const invitation = await this.adapter.invitations.findById(invitationId)
    if (!invitation || invitation.organizationId !== organizationId) throw new AuthError(AUTH_ERRORS.INVITATION_INVALID)
    await this.adapter.invitations.update(invitation.id, {status: "revoked"})
    await recordAudit(this.deps, {
      type: "auth.invitation.revoked",
      actorId,
      tenantId: organizationId,
      metadata: {invitationId},
    }, ctx)
  }

  async acceptInvitation(userId: string, token: string, ctx: Record<string, any> = {}): Promise<AuthMembership> {
    const invitation = await this.adapter.invitations.findOne({tokenHash: sha256(token)})
    if (!invitation || invitation.status !== "pending") throw new AuthError(AUTH_ERRORS.INVITATION_INVALID)
    if (Date.parse(invitation.expiresAt) <= this.deps.now()) {
      await this.adapter.invitations.update(invitation.id, {status: "expired"})
      throw new AuthError(AUTH_ERRORS.INVITATION_INVALID)
    }
    const user = await this.adapter.users.findById(userId)
    if (!user || user.deletedAt) throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
    const identifier = invitation.targetIdentifier.includes("@") ? normalizeEmail(invitation.targetIdentifier) : invitation.targetIdentifier
    const candidates = [user.email, user.username, user.phone]
      .filter((value): value is string => Boolean(value))
      .map(value => value.includes("@") ? normalizeEmail(value) : value)
    if (!candidates.includes(identifier)) throw new AuthError(AUTH_ERRORS.INVITATION_TARGET)
    return this.adapter.transaction(async () => {
      const membership = await this.addMember(
        invitation.inviterId,
        invitation.organizationId,
        userId,
        invitation.roleId ?? undefined,
        ctx,
      )
      await this.adapter.invitations.update(invitation.id, {
        status: "accepted",
        acceptedAt: iso(this.deps.now()),
      })
      await this.adapter.users.update(userId, {lastOrganizationId: invitation.organizationId})
      await recordAudit(this.deps, {
        type: "auth.invitation.accepted",
        actorId: userId,
        tenantId: invitation.organizationId,
        metadata: {invitationId: invitation.id},
      }, ctx)
      await this.deps.events.publish(AUTH_EVENTS.AuthInvitationAccepted, {
        invitationId: invitation.id,
        organizationId: invitation.organizationId,
        userId,
      }, {actorId: userId, tenantId: invitation.organizationId, correlationId: ctx.requestId})
      return membership
    })
  }

  async createApiKey(actorId: string, organizationId: string, name: string, options: {expiresAt?: string; type?: "server" | "public"} = {}, ctx: Record<string, any> = {}): Promise<{apiKey: AuthApiKey; secret: string}> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const publicId = `ak_${randomToken(12).replace(/[^a-zA-Z0-9]/g, "").slice(0, 16)}`
    const secret = randomToken(32)
    const full = `${publicId}.${secret}`
    const apiKey = await this.adapter.apiKeys.create({
      organizationId,
      name: name || "Clé API",
      publicId,
      secretHash: sha256(full),
      type: options.type ?? "server",
      expiresAt: options.expiresAt ?? null,
      status: "active",
      lastUsedAt: null,
      createdBy: actorId,
    })
    await recordAudit(this.deps, {
      type: "auth.api-key.created",
      actorId,
      tenantId: organizationId,
      metadata: {apiKeyId: apiKey.id},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthApiKeyCreated, {
      apiKeyId: apiKey.id,
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    return {apiKey, secret: full}
  }

  async listApiKeys(organizationId: string): Promise<Omit<AuthApiKey, "secretHash">[]> {
    const keys = await this.adapter.apiKeys.findMany({organizationId}, {orderBy: "createdAt", order: "desc"})
    return keys.map(({secretHash, ...key}) => key)
  }

  async revokeApiKey(actorId: string, organizationId: string, apiKeyId: string, ctx: Record<string, any> = {}): Promise<void> {
    const key = await this.adapter.apiKeys.findById(apiKeyId)
    if (!key || key.organizationId !== organizationId) throw new AuthError(AUTH_ERRORS.API_KEY_INVALID)
    await this.adapter.apiKeys.update(key.id, {status: "revoked"})
    await recordAudit(this.deps, {
      type: "auth.api-key.revoked",
      actorId,
      tenantId: organizationId,
      metadata: {apiKeyId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthApiKeyRevoked, {
      apiKeyId,
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
  }

  async rotateApiKey(actorId: string, organizationId: string, apiKeyId: string, ctx: Record<string, any> = {}): Promise<{apiKey: AuthApiKey; secret: string}> {
    const key = await this.adapter.apiKeys.findById(apiKeyId)
    if (!key || key.organizationId !== organizationId) throw new AuthError(AUTH_ERRORS.API_KEY_INVALID)
    if (key.status !== "active") throw new AuthError(AUTH_ERRORS.API_KEY_EXPIRED)
    await this.revokeApiKey(actorId, organizationId, apiKeyId, ctx)
    return this.createApiKey(actorId, organizationId, key.name, {
      ...(key.expiresAt ? {expiresAt: key.expiresAt} : {}),
      type: key.type,
    }, ctx)
  }

  async setCapability(actorId: string, organizationId: string, capabilityId: string, state: boolean, ctx: Record<string, any> = {}): Promise<void> {
    const organization = await this.adapter.organizations.findById(organizationId)
    if (!organization || organization.deletedAt) throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
    const existing = await this.adapter.organizationCapabilities.findOne({organizationId, capabilityId})
    const rootOnly = this.config.tenant.rootOnlyCapabilities?.includes(capabilityId) ?? false
    if (rootOnly && organization.id !== organization.rootId) {
      throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED, {reason: "root-only", capabilityId})
    }
    if (existing) {
      await this.adapter.organizationCapabilities.update(existing.id, {state, source: "explicit"})
    } else {
      await this.adapter.organizationCapabilities.create({
        organizationId,
        capabilityId,
        state,
        source: "explicit",
        expiresAt: null,
        rootOnly,
      })
    }
    await recordAudit(this.deps, {
      type: "auth.organization.capability.changed",
      actorId,
      tenantId: organizationId,
      metadata: {capabilityId, state},
    }, ctx)
  }

  async capabilities(organizationId: string): Promise<string[]> {
    const declared = await this.adapter.organizationCapabilities.findMany({organizationId, state: true})
    return declared.map(item => item.capabilityId)
  }

  view(organization: AuthOrganization, isFounder: boolean, role: string | null, lastOrganizationId?: string | null): OrganizationView {
    return {
      id: organization.id,
      name: organization.name,
      description: organization.description ?? null,
      code: organization.code ?? null,
      country: organization.country ?? null,
      logoUrl: organization.logoUrl ?? null,
      parentId: organization.parentId ?? null,
      rootId: organization.rootId ?? null,
      isFounder,
      role,
      lastOrganizationId: lastOrganizationId ?? null,
    }
  }
}
