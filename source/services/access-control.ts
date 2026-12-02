import type {
  AuthModule,
  AuthRole,
  AuthRoleAssignment,
  PermissionGrant,
  RoleView,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {
  iso,
  recordAudit,
  type ServiceDependencies,
} from "./support.ts"
import {AUTH_EVENTS} from "../events.ts"

export interface DefaultRoleDefinition {
  name: string
  level: number
  color: string
  permissions: PermissionGrant[]
}

const CRUD = ["create", "read", "update", "delete"]

function grant(domain: string, actions: string[] = CRUD, extra: Partial<PermissionGrant> = {}): PermissionGrant {
  return {domain, actions, origin: "core", ...extra}
}

function allDomains(...domains: string[]): PermissionGrant[] {
  return domains.map(domain => grant(domain))
}

export const CORE_DOMAINS = [
  "user",
  "organization",
  "member",
  "invitation",
  "role",
  "api-key",
  "session",
  "preference",
  "setting",
  "audit",
  "activity",
  "privacy",
  "document",
  "consent",
  "oauth-client",
  "oauth-scope",
  "otp",
  "mfa",
  "device",
  "credential",
]

export const DEFAULT_ROLES: DefaultRoleDefinition[] = [
  {
    name: "Root",
    level: 99.99,
    color: "#111827",
    permissions: CORE_DOMAINS.map(domain => grant(domain, CRUD)),
  },
  {
    name: "SuperAdmin",
    level: 90,
    color: "#7c3aed",
    permissions: allDomains(
      "user", "organization", "member", "invitation", "role", "api-key",
      "session", "preference", "setting", "audit", "activity", "privacy",
      "document", "consent", "oauth-client", "oauth-scope", "otp", "mfa", "device", "credential",
    ),
  },
  {
    name: "Admin",
    level: 80,
    color: "#2563eb",
    permissions: allDomains(
      "user", "organization", "member", "invitation", "role", "api-key",
      "session", "preference", "setting", "audit", "activity", "privacy",
      "document", "consent", "oauth-client", "oauth-scope", "otp", "mfa", "device",
    ),
  },
  {
    name: "Manager",
    level: 70,
    color: "#0891b2",
    permissions: [
      grant("user", ["read", "update"]),
      grant("organization", ["read", "update"]),
      grant("member", ["create", "read", "update"]),
      grant("invitation", ["create", "read", "update"]),
      grant("role", ["read"]),
      grant("api-key", ["read"]),
      grant("session", ["read", "delete"]),
      grant("preference", ["read"]),
      grant("setting", ["read", "update"]),
      grant("activity", ["read"]),
    ],
  },
  {
    name: "Editor",
    level: 60,
    color: "#059669",
    permissions: [
      grant("user", ["read"]),
      grant("organization", ["read"]),
      grant("member", ["read"]),
      grant("preference", ["read", "update"]),
      grant("setting", ["read"]),
    ],
  },
  {
    name: "Moderator",
    level: 50,
    color: "#65a30d",
    permissions: [
      grant("user", ["read", "update"]),
      grant("member", ["read"]),
      grant("session", ["read", "delete"]),
      grant("audit", ["read"]),
      grant("activity", ["read"]),
    ],
  },
  {
    name: "Analyst",
    level: 40,
    color: "#ca8a04",
    permissions: [
      grant("user", ["read"]),
      grant("organization", ["read"]),
      grant("activity", ["read"]),
      grant("audit", ["read"]),
      grant("setting", ["read"]),
      grant("preference", ["read"]),
    ],
  },
  {
    name: "Commercial",
    level: 35,
    color: "#ea580c",
    permissions: [
      grant("user", ["read"]),
      grant("organization", ["read"]),
      grant("member", ["read"]),
      grant("preference", ["read", "update"]),
    ],
  },
  {
    name: "Operator",
    level: 30,
    color: "#dc2626",
    permissions: [
      grant("user", ["read"]),
      grant("session", ["read"]),
      grant("activity", ["read"]),
      grant("preference", ["read", "update"]),
    ],
  },
  {
    name: "Contributor",
    level: 20,
    color: "#db2777",
    permissions: [
      grant("preference", ["read", "update"]),
      grant("setting", ["read"]),
      grant("document", ["read"]),
    ],
  },
  {
    name: "Caissier",
    level: 15,
    color: "#d97706",
    permissions: [
      grant("user", ["read"]),
      grant("preference", ["read", "update"]),
    ],
  },
  {
    name: "User",
    level: 10,
    color: "#52525b",
    permissions: [
      grant("preference", ["create", "read", "update", "delete"]),
      grant("setting", ["read"]),
      grant("session", ["read", "delete"]),
      grant("document", ["read"]),
      grant("consent", ["create", "read", "delete"]),
      grant("mfa", ["create", "read", "delete"]),
      grant("otp", ["create"]),
    ],
  },
  {
    name: "Guest",
    level: 5,
    color: "#71717a",
    permissions: [
      grant("document", ["read"]),
    ],
  },
  {
    name: "Viewer",
    level: 0,
    color: "#a1a1aa",
    permissions: [
      grant("document", ["read"]),
      grant("preference", ["read"]),
    ],
  },
]

export function permissionKey(grant: PermissionGrant, action: string): string {
  return `${grant.domain}:${action}`
}

export class AccessControlService {
  private readonly cache = new Map<string, {expiresAt: number; permissions: string[]; roles: AuthRole[]}>()
  private readonly cacheTtlMs: number

  constructor(private readonly deps: ServiceDependencies, cacheTtlMs = 5_000) {
    this.cacheTtlMs = cacheTtlMs
  }

  private get adapter() {
    return this.deps.adapter
  }

  private invalidate(userId?: string, organizationId?: string | null): void {
    if (!userId) {
      this.cache.clear()
      return
    }
    const prefix = `${userId}|${organizationId ?? ""}`
    for (const key of this.cache.keys()) {
      if (key.startsWith(prefix) || key.startsWith(`${userId}|`)) this.cache.delete(key)
    }
  }

  async seedDefaultRoles(organizationId: string, policy: DefaultRoleDefinition[] = DEFAULT_ROLES): Promise<AuthRole[]> {
    const roles: AuthRole[] = []
    for (const definition of policy) {
      const existing = await this.adapter.roles.findOne({organizationId, name: definition.name})
      if (existing) {
        roles.push(existing)
        continue
      }
      roles.push(await this.adapter.roles.create({
        organizationId,
        name: definition.name,
        color: definition.color,
        level: definition.level,
        permissions: definition.permissions.map(item => ({...item, actions: [...item.actions]})),
        status: "active",
        isSystem: true,
      }))
    }
    this.invalidate()
    return roles
  }

  async founderRole(organizationId: string): Promise<AuthRole | null> {
    return this.adapter.roles.findOne({organizationId, name: "Admin"})
      ?? this.adapter.roles.findOne({organizationId, level: 80})
  }

  async administratorRole(organizationId: string): Promise<AuthRole | null> {
    const roles = await this.adapter.roles.findMany({organizationId, status: "active"})
    return roles.filter(role => role.level >= 70).sort((a, b) => b.level - a.level)[0] ?? null
  }

  async listRoles(organizationId: string | null): Promise<RoleView[]> {
    const roles = await this.adapter.roles.findMany(
      organizationId ? {organizationId} : {},
      {orderBy: "level", order: "desc"},
    )
    return roles.map(role => this.roleView(role))
  }

  async defaultRoles(): Promise<RoleView[]> {
    return DEFAULT_ROLES.map((role, index) => ({
      id: `default:${role.name.toLowerCase()}`,
      name: role.name,
      color: role.color,
      level: role.level,
      permissions: role.permissions,
      status: "active",
      isSystem: true,
    }))
  }

  private roleView(role: AuthRole): RoleView {
    return {
      id: role.id,
      name: role.name,
      color: role.color ?? null,
      level: role.level,
      permissions: role.permissions,
      status: role.status,
      isSystem: role.isSystem,
    }
  }

  validateLevel(level: number): number {
    if (!Number.isFinite(level) || level < 0 || level > 99.99) {
      throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {
        field: "level",
        hint: "Le niveau doit être compris entre 0.00 et 99.99.",
      })
    }
    return Math.round(level * 100) / 100
  }

  async createRole(actorId: string, organizationId: string, input: {name: string; level: number; color?: string; permissions?: PermissionGrant[]}, ctx: Record<string, any> = {}): Promise<RoleView> {
    if (!input.name?.trim()) throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {field: "name"})
    const level = this.validateLevel(input.level)
    const existing = await this.adapter.roles.findOne({organizationId, name: input.name})
    if (existing) throw new AuthError(AUTH_ERRORS.IDENTIFIER_CONFLICT, {field: "role.name"})
    const role = await this.adapter.roles.create({
      organizationId,
      name: input.name.trim(),
      color: input.color ?? null,
      level,
      permissions: this.validatePermissions(input.permissions ?? []),
      status: "active",
      isSystem: false,
    })
    await recordAudit(this.deps, {
      type: "auth.role.created",
      actorId,
      tenantId: organizationId,
      metadata: {roleId: role.id, name: role.name, level: role.level},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthRoleChanged, {
      roleId: role.id,
      action: "created",
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate()
    return this.roleView(role)
  }

  async updateRole(actorId: string, organizationId: string, roleId: string, patch: {name?: string; level?: number; color?: string; permissions?: PermissionGrant[]; status?: "active" | "disabled"}, ctx: Record<string, any> = {}): Promise<RoleView> {
    const role = await this.adapter.roles.findById(roleId)
    if (!role || role.organizationId !== organizationId) throw new AuthError(AUTH_ERRORS.ROLE_INVALID)
    if (role.level === 99.99 && patch.level !== undefined && patch.level !== 99.99) {
      throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {hint: "Le niveau du rôle Root est immuable."})
    }
    const updated = await this.adapter.roles.update(roleId, {
      ...(patch.name !== undefined ? {name: patch.name.trim()} : {}),
      ...(patch.level !== undefined ? {level: this.validateLevel(patch.level)} : {}),
      ...(patch.color !== undefined ? {color: patch.color} : {}),
      ...(patch.permissions !== undefined ? {permissions: this.validatePermissions(patch.permissions)} : {}),
      ...(patch.status !== undefined ? {status: patch.status} : {}),
    })
    await recordAudit(this.deps, {
      type: "auth.role.updated",
      actorId,
      tenantId: organizationId,
      metadata: {roleId, fields: Object.keys(patch)},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthRoleChanged, {
      roleId,
      action: "updated",
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate()
    return this.roleView(updated!)
  }

  async deleteRole(actorId: string, organizationId: string, roleId: string, ctx: Record<string, any> = {}): Promise<void> {
    const role = await this.adapter.roles.findById(roleId)
    if (!role || role.organizationId !== organizationId) throw new AuthError(AUTH_ERRORS.ROLE_INVALID)
    if (role.isSystem) throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {hint: "Un rôle système ne peut pas être supprimé."})
    if (role.level >= 70) {
      const admins = await this.administratorCount(organizationId)
      if (admins <= 1) throw new AuthError(AUTH_ERRORS.ROLE_LAST_ADMIN)
    }
    const assignments = await this.adapter.roleAssignments.findMany({roleId, organizationId, status: "active"})
    await this.adapter.transaction(async () => {
      for (const assignment of assignments) {
        await this.adapter.roleAssignments.update(assignment.id, {status: "revoked", revokedAt: iso(this.deps.now())})
      }
      await this.adapter.roles.update(roleId, {status: "disabled"})
    })
    await recordAudit(this.deps, {
      type: "auth.role.deleted",
      actorId,
      tenantId: organizationId,
      metadata: {roleId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthRoleChanged, {
      roleId,
      action: "deleted",
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate()
  }

  private validatePermissions(input: PermissionGrant[]): PermissionGrant[] {
    const output: PermissionGrant[] = []
    for (const item of input) {
      if (!item.domain || !Array.isArray(item.actions) || !item.actions.length) {
        throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {hint: "Chaque permission doit déclarer un domaine et au moins une action."})
      }
      output.push({
        domain: item.domain,
        actions: [...new Set(item.actions)],
        scope: item.scope ?? null,
        origin: item.origin ?? (item.domain.includes(":") ? "module" : "core"),
        prerequisite: item.prerequisite ?? null,
      })
    }
    return output
  }

  async assignRole(userId: string, roleId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<AuthRoleAssignment> {
    const role = await this.adapter.roles.findById(roleId)
    if (!role || role.organizationId !== organizationId || role.status !== "active") {
      throw new AuthError(AUTH_ERRORS.ROLE_INVALID)
    }
    const membership = await this.adapter.memberships.findOne({userId, organizationId, status: "active"})
    if (!membership) throw new AuthError(AUTH_ERRORS.MEMBERSHIP_REQUIRED)
    const existing = await this.adapter.roleAssignments.findOne({
      userId,
      roleId,
      organizationId,
      status: "active",
    })
    if (existing) return existing
    const assignment = await this.adapter.roleAssignments.create({
      userId,
      roleId,
      organizationId,
      status: "active",
      grantedAt: iso(this.deps.now()),
      revokedAt: null,
      permissionSnapshot: role.permissions,
    })
    await recordAudit(this.deps, {
      type: "auth.role.assigned",
      actorId: ctx.actorId,
      tenantId: organizationId,
      metadata: {userId, roleId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthRoleAssigned, {
      roleId,
      userId,
      organizationId,
      action: "assigned",
    }, {actorId: ctx.actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate(userId, organizationId)
    return assignment
  }

  async revokeRole(userId: string, roleId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<void> {
    const assignment = await this.adapter.roleAssignments.findOne({
      userId,
      roleId,
      organizationId,
      status: "active",
    })
    if (!assignment) return
    const role = await this.adapter.roles.findById(roleId)
    if (role && role.level >= 70) {
      const admins = await this.administratorCount(organizationId)
      if (admins <= 1) throw new AuthError(AUTH_ERRORS.ROLE_LAST_ADMIN)
    }
    await this.adapter.roleAssignments.update(assignment.id, {status: "revoked", revokedAt: iso(this.deps.now())})
    await recordAudit(this.deps, {
      type: "auth.role.unassigned",
      actorId: ctx.actorId,
      tenantId: organizationId,
      metadata: {userId, roleId},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthRoleAssigned, {
      roleId,
      userId,
      organizationId,
      action: "unassigned",
    }, {actorId: ctx.actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate(userId, organizationId)
  }

  async revokeAllRoles(userId: string, organizationId: string): Promise<void> {
    const assignments = await this.adapter.roleAssignments.findMany({userId, organizationId, status: "active"})
    for (const assignment of assignments) {
      await this.adapter.roleAssignments.update(assignment.id, {status: "revoked", revokedAt: iso(this.deps.now())})
    }
    this.invalidate(userId, organizationId)
  }

  async rolesOf(userId: string, organizationId: string | null): Promise<AuthRole[]> {
    const cacheKey = `${userId}|${organizationId ?? ""}`
    const cached = this.cache.get(cacheKey)
    if (cached && cached.expiresAt > Date.now()) return cached.roles
    const assignments = await this.adapter.roleAssignments.findMany({
      userId,
      ...(organizationId ? {organizationId} : {}),
      status: "active",
    })
    const roles: AuthRole[] = []
    for (const assignment of assignments) {
      if (organizationId && assignment.organizationId !== organizationId) continue
      const role = await this.adapter.roles.findById(assignment.roleId)
      if (role && role.status === "active") roles.push(role)
    }
    const permissions = await this.computePermissionKeys(roles)
    this.cache.set(cacheKey, {expiresAt: Date.now() + this.cacheTtlMs, permissions, roles})
    return roles
  }

  async roleNames(userId: string, organizationId: string | null): Promise<string[]> {
    return (await this.rolesOf(userId, organizationId)).map(role => role.name)
  }

  async primaryRole(userId: string, organizationId: string | null): Promise<AuthRole | null> {
    const roles = await this.rolesOf(userId, organizationId)
    return roles.sort((a, b) => b.level - a.level)[0] ?? null
  }

  async permissionsOf(userId: string, organizationId: string | null): Promise<PermissionGrant[]> {
    const roles = await this.rolesOf(userId, organizationId)
    const merged = new Map<string, PermissionGrant>()
    for (const role of roles) {
      for (const grant of role.permissions) {
        const key = `${grant.domain}|${grant.scope ?? ""}|${grant.origin ?? ""}`
        const current = merged.get(key)
        if (!current) {
          merged.set(key, {...grant, actions: [...grant.actions]})
        } else {
          current.actions = [...new Set([...current.actions, ...grant.actions])]
          current.prerequisite = current.prerequisite ?? grant.prerequisite
        }
      }
    }
    return [...merged.values()]
  }

  private async computePermissionKeys(roles: AuthRole[]): Promise<string[]> {
    const keys = new Set<string>()
    for (const role of roles) {
      for (const grant of role.permissions) {
        for (const action of grant.actions) keys.add(`${grant.domain}:${action}`)
      }
    }
    return [...keys].sort()
  }

  async permissionKeys(userId: string, organizationId: string | null): Promise<string[]> {
    const roles = await this.rolesOf(userId, organizationId)
    return this.computePermissionKeys(roles)
  }

  async effectivePermissions(userId: string, organizationId: string | null): Promise<Record<string, string[]>> {
    const grants = await this.permissionsOf(userId, organizationId)
    const matrix: Record<string, string[]> = {}
    for (const grant of grants) {
      matrix[grant.domain] = [...new Set([...(matrix[grant.domain] ?? []), ...grant.actions])].sort()
    }
    return matrix
  }

  async isRoot(userId: string, organizationId: string | null): Promise<boolean> {
    return (await this.rolesOf(userId, organizationId)).some(role => role.level === 99.99)
  }

  async hasPermission(userId: string, organizationId: string | null, domain: string, action: string): Promise<boolean> {
    try {
      const roles = await this.rolesOf(userId, organizationId)
      if (roles.some(role => role.level === 99.99)) {
        return (await this.moduleAllowed(domain)) && (await this.parentModuleAllowed(domain))
      }
      if (!(await this.moduleAllowed(domain)) || !(await this.parentModuleAllowed(domain))) return false
      return roles.some(role =>
        role.permissions.some(grant => grant.domain === domain && grant.actions.includes(action)),
      )
    } catch {
      return false // fail closed
    }
  }

  async assertCan(userId: string, organizationId: string | null, domain: string, action: string, ctx: Record<string, any> = {}): Promise<void> {
    if (await this.hasPermission(userId, organizationId, domain, action)) return
    await recordAudit(this.deps, {
      type: "auth.permission.denied",
      actorId: userId,
      tenantId: organizationId ?? undefined,
      result: "failure",
      metadata: {permission: `${domain}:${action}`},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthPermissionDenied, {
      userId,
      permission: `${domain}:${action}`,
      reason: "permission",
    }, {actorId: userId, tenantId: organizationId ?? undefined, correlationId: ctx.requestId})
    throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED, {permission: `${domain}:${action}`})
  }

  private async moduleAllowed(domain: string): Promise<boolean> {
    if (!domain.includes(":")) return true
    const moduleName = domain.split(":")[0]
    const module = await this.adapter.modules.findOne({name: moduleName})
    if (!module) return false
    return module.installationState === "installed" && module.activationState === "active"
  }

  private async parentModuleAllowed(domain: string): Promise<boolean> {
    if (!domain.includes(":")) return true
    const moduleName = domain.split(":")[0]
    const module = await this.adapter.modules.findOne({name: moduleName})
    if (!module?.parentId) return true
    const parent = await this.adapter.modules.findById(module.parentId)
    if (!parent) return false
    return parent.installationState === "installed" && parent.activationState === "active"
  }

  async isAdministrator(userId: string, organizationId: string): Promise<boolean> {
    return (await this.rolesOf(userId, organizationId)).some(role => role.level >= 70)
  }

  async administratorCount(organizationId: string): Promise<number> {
    const assignments = await this.adapter.roleAssignments.findMany({organizationId, status: "active"})
    let count = 0
    for (const assignment of assignments) {
      const role = await this.adapter.roles.findById(assignment.roleId)
      if (role && role.level >= 70) count += 1
    }
    return count
  }

  async compareRoles(roleA: string, roleB: string): Promise<{added: string[]; removed: string[]; common: string[]}> {
    const first = await this.adapter.roles.findById(roleA)
    const second = await this.adapter.roles.findById(roleB)
    if (!first || !second) throw new AuthError(AUTH_ERRORS.ROLE_INVALID)
    const keys = (role: AuthRole) => new Set(role.permissions.flatMap(grant => grant.actions.map(action => `${grant.domain}:${action}`)))
    const left = keys(first)
    const right = keys(second)
    return {
      added: [...right].filter(key => !left.has(key)).sort(),
      removed: [...left].filter(key => !right.has(key)).sort(),
      common: [...left].filter(key => right.has(key)).sort(),
    }
  }

  calculateLevelBetween(lower: number, upper: number): number {
    this.validateLevel(lower)
    this.validateLevel(upper)
    if (upper - lower < 0.01) {
      throw new AuthError(AUTH_ERRORS.ROLE_INVALID, {hint: "L'intervalle entre les deux rôles est trop étroit."})
    }
    return Math.round(((lower + upper) / 2) * 100) / 100
  }

  adjustLevelFromBase(base: number): number {
    const next = Math.round((base + 0.01) * 100) / 100
    return next > 99.99 ? 99.99 : next
  }

  async registerModule(input: {name: string; domains?: string[]; parentName?: string; active?: boolean; installed?: boolean}): Promise<AuthModule> {
    const existing = await this.adapter.modules.findOne({name: input.name})
    const parent = input.parentName ? await this.adapter.modules.findOne({name: input.parentName}) : null
    const patch = {
      name: input.name,
      installationState: (input.installed === false ? "absent" : "installed") as AuthModule["installationState"],
      activationState: (input.active === false ? "inactive" : "active") as AuthModule["activationState"],
      domains: input.domains ?? [],
      parentId: parent?.id ?? null,
    }
    const module = existing
      ? await this.adapter.modules.update(existing.id, patch)
      : await this.adapter.modules.create(patch)
    this.invalidate()
    return module!
  }

  async moduleHierarchy(): Promise<Array<{ name: string; active: boolean; domains: string[]; parent: string | null }>> {
    const modules = await this.adapter.modules.findMany()
    const byId = new Map(modules.map(module => [module.id, module]))
    return modules.map(module => ({
      name: module.name,
      active: module.installationState === "installed" && module.activationState === "active",
      domains: module.domains,
      parent: module.parentId ? byId.get(module.parentId)?.name ?? null : null,
    }))
  }
}
