import crypto from "node:crypto"
import type {
  AuthSetting,
  AuthUserPreference,
  SettingDefinition,
  SettingResolution,
  SettingScope,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {
  assertCapability,
  iso,
  recordAudit,
  type ServiceDependencies,
} from "./support.ts"
import {AUTH_EVENTS} from "../events.ts"
import {sha256} from "../utils/crypto.ts"
import type {AccessControlService} from "./access-control.ts"
import type {OrganizationService} from "./organization.ts"

const KEY_PATTERN = /^[a-zA-Z0-9_.:-]{1,128}$/

const DEFAULT_SETTINGS: SettingDefinition[] = [
  {
    key: "ui.theme",
    label: "Thème",
    description: "Thème de l'interface",
    type: "enum",
    allowedScopes: ["device", "user", "organization"],
    defaultValue: "system",
    validation: {values: ["system", "light", "dark"]},
    isSecret: false,
  },
  {
    key: "ui.locale",
    label: "Langue",
    description: "Langue d'affichage",
    type: "string",
    allowedScopes: ["device", "user", "organization"],
    defaultValue: "fr",
    isSecret: false,
  },
  {
    key: "ui.density",
    label: "Densité",
    type: "enum",
    allowedScopes: ["device", "user"],
    defaultValue: "comfortable",
    validation: {values: ["compact", "comfortable"]},
    isSecret: false,
  },
  {
    key: "notifications.security",
    label: "Notifications de sécurité",
    type: "boolean",
    allowedScopes: ["user"],
    defaultValue: true,
    isSecret: false,
  },
  {
    key: "privacy.last-organization",
    label: "Dernière organisation",
    type: "string",
    allowedScopes: ["user", "organization"],
    defaultValue: null,
    isSecret: false,
  },
]

const SCOPE_PRECEDENCE: SettingScope[] = ["device", "user", "organization", "module", "default"]

export class PreferencesService {
  accessControl?: AccessControlService
  organizations?: OrganizationService

  private readonly definitions = new Map<string, SettingDefinition>()
  private readonly cache = new Map<string, {expiresAt: number; value: SettingResolution}>()

  constructor(private readonly deps: ServiceDependencies) {
    for (const definition of DEFAULT_SETTINGS) this.definitions.set(definition.key, definition)
  }

  private get adapter() {
    return this.deps.adapter
  }

  registerSetting(definition: SettingDefinition): this {
    this.validateDefinition(definition)
    this.definitions.set(definition.key, definition)
    this.invalidate(definition.key)
    return this
  }

  registerSettings(definitions: SettingDefinition[]): this {
    for (const definition of definitions) this.registerSetting(definition)
    return this
  }

  listDefinitions(): SettingDefinition[] {
    return [...this.definitions.values()].sort((left, right) => left.key.localeCompare(right.key))
  }

  private validateDefinition(definition: SettingDefinition): void {
    if (!KEY_PATTERN.test(definition.key)) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {field: "key"})
    if (!definition.allowedScopes.length) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {field: "allowedScopes"})
    if (definition.defaultValue !== undefined) this.validateValue(definition, definition.defaultValue)
  }

  private validateValue(definition: SettingDefinition, value: unknown): void {
    const type = definition.type
    const valid = type === "string" ? typeof value === "string"
      : type === "number" ? typeof value === "number" && Number.isFinite(value)
        : type === "boolean" ? typeof value === "boolean"
          : type === "enum" ? (Array.isArray(definition.validation?.values) && definition.validation.values.includes(value as never))
            : type === "array" ? Array.isArray(value)
              : type === "object" ? Boolean(value && typeof value === "object" && !Array.isArray(value))
                : false
    if (!valid) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {key: definition.key, type, value})
  }

  private invalidate(key?: string): void {
    if (!key) this.cache.clear()
    else this.cache.delete(key)
  }

  private encryptionKey(): Buffer {
    const env = this.deps.config.secrets.encryptionKeyEnv
      ? process.env[this.deps.config.secrets.encryptionKeyEnv]
      : undefined
    const fallback = process.env[this.deps.config.secrets.accessTokenEnv]
    return crypto.createHash("sha256").update(env ?? fallback ?? "raiton-auth-preference-key").digest()
  }

  private encrypt(value: unknown): unknown {
    const iv = crypto.randomBytes(12)
    const cipher = crypto.createCipheriv("aes-256-gcm", this.encryptionKey(), iv)
    const encoded = Buffer.from(JSON.stringify(value))
    const encrypted = Buffer.concat([cipher.update(encoded), cipher.final()])
    return {
      __encrypted: true,
      iv: iv.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
      data: encrypted.toString("base64url"),
    }
  }

  private decrypt(value: any): unknown {
    if (!value || typeof value !== "object" || value.__encrypted !== true) return value
    try {
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        this.encryptionKey(),
        Buffer.from(value.iv, "base64url"),
      )
      decipher.setAuthTag(Buffer.from(value.tag, "base64url"))
      const decrypted = Buffer.concat([
        decipher.update(Buffer.from(value.data, "base64url")),
        decipher.final(),
      ])
      return JSON.parse(decrypted.toString("utf8"))
    } catch {
      return undefined
    }
  }

  private decode(row: { value: unknown }, definition?: SettingDefinition): unknown {
    const value = this.decrypt(row.value)
    if (definition?.isSecret) return "[secret]"
    return value
  }

  private encode(value: unknown, definition?: SettingDefinition): unknown {
    return definition?.isSecret ? this.encrypt(value) : value
  }

  async setUserPreference(userId: string, key: string, value: unknown, options: {deviceId?: string | null; tenantId?: string | null} = {}, ctx: Record<string, any> = {}): Promise<SettingResolution> {
    await assertCapability(this.deps, "preferences")
    if (!KEY_PATTERN.test(key)) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {field: "key"})
    const definition = this.definitions.get(key)
    if (definition) {
      this.validateValue(definition, value)
      if (options.deviceId && !definition.allowedScopes.includes("device")) {
        throw new AuthError(AUTH_ERRORS.PREFERENCE_SCOPE, {key, scope: "device"})
      }
    }
    const existing = await this.adapter.userPreferences.findOne({
      userId,
      key,
      deviceId: options.deviceId ?? null,
      ...(options.tenantId !== undefined ? {tenantId: options.tenantId} : {}),
    })
    const record = existing
      ? await this.adapter.userPreferences.update(existing.id, {
        value: this.encode(value, definition),
        status: "active",
      })
      : await this.adapter.userPreferences.create({
        userId,
        key,
        value: this.encode(value, definition),
        deviceId: options.deviceId ?? null,
        tenantId: options.tenantId ?? null,
        status: "active",
      })
    await recordAudit(this.deps, {
      type: "auth.preference.changed",
      actorId: userId,
      tenantId: options.tenantId ?? undefined,
      metadata: {key, scope: options.deviceId ? "device" : "user"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthPreferenceChanged, {
      userId,
      key,
      scope: options.deviceId ? "device" : "user",
    }, {actorId: userId, tenantId: options.tenantId ?? undefined, correlationId: ctx.requestId})
    this.invalidate(key)
    return {key, value: this.decode(record!, definition), source: options.deviceId ? "device" : "user"}
  }

  async setOrganizationPreference(actorId: string, organizationId: string, key: string, value: unknown, ctx: Record<string, any> = {}): Promise<SettingResolution> {
    await assertCapability(this.deps, "preferences")
    if (!KEY_PATTERN.test(key)) throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {field: "key"})
    const definition = this.definitions.get(key)
    if (definition) {
      this.validateValue(definition, value)
      if (!definition.allowedScopes.includes("organization")) {
        throw new AuthError(AUTH_ERRORS.PREFERENCE_SCOPE, {key, scope: "organization"})
      }
    }
    if (this.accessControl) {
      await this.accessControl.assertCan(actorId, organizationId, "setting", "update", ctx)
      const role = await this.accessControl.primaryRole(actorId, organizationId)
      if (!role || role.level < 70) throw new AuthError(AUTH_ERRORS.PERMISSION_DENIED)
    }
    const existing = await this.adapter.organizationPreferences.findOne({organizationId, key})
    const record = existing
      ? await this.adapter.organizationPreferences.update(existing.id, {
        value: this.encode(value, definition),
        status: "active",
      })
      : await this.adapter.organizationPreferences.create({
        organizationId,
        key,
        value: this.encode(value, definition),
        status: "active",
      })
    await recordAudit(this.deps, {
      type: "auth.setting.changed",
      actorId,
      tenantId: organizationId,
      metadata: {key, scope: "organization"},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthSettingChanged, {
      key,
      scope: "organization",
      organizationId,
    }, {actorId, tenantId: organizationId, correlationId: ctx.requestId})
    this.invalidate(key)
    return {key, value: this.decode(record!, definition), source: "organization"}
  }

  async setSetting(actorId: string, organizationId: string | null, input: {key: string; scope: SettingScope; value: unknown; module?: string; deviceId?: string; userId?: string}, ctx: Record<string, any> = {}): Promise<SettingResolution> {
    await assertCapability(this.deps, "preferences")
    const definition = this.definitions.get(input.key)
    if (!definition) throw new AuthError(AUTH_ERRORS.SETTING_UNKNOWN, {key: input.key})
    this.validateValue(definition, input.value)
    if (!definition.allowedScopes.includes(input.scope)) {
      throw new AuthError(AUTH_ERRORS.PREFERENCE_SCOPE, {key: input.key, scope: input.scope})
    }
    if (input.scope === "organization") {
      if (!organizationId) throw new AuthError(AUTH_ERRORS.TENANT_REQUIRED)
      return this.setOrganizationPreference(actorId, organizationId, input.key, input.value, ctx)
    }
    if (input.scope === "device" && !input.deviceId) {
      throw new AuthError(AUTH_ERRORS.PREFERENCE_INVALID, {hint: "Un identifiant d'appareil résolu est requis."})
    }
    const where = {
      key: input.key,
      scope: input.scope,
      type: definition.type,
      module: input.module ?? null,
      userId: input.scope === "user" ? (input.userId ?? actorId) : null,
      deviceId: input.scope === "device" ? (input.deviceId ?? null) : null,
      organizationId: organizationId ?? null,
    }
    const existing = await this.adapter.settings.findOne(where as any)
    const record = existing
      ? await this.adapter.settings.update(existing.id, {value: this.encode(input.value, definition), status: "active"})
      : await this.adapter.settings.create({
        ...where,
        value: this.encode(input.value, definition),
        status: "active",
      } as any)
    await recordAudit(this.deps, {
      type: "auth.setting.changed",
      actorId,
      tenantId: organizationId ?? undefined,
      metadata: {key: input.key, scope: input.scope, module: input.module},
    }, ctx)
    await this.deps.events.publish(AUTH_EVENTS.AuthSettingChanged, {
      key: input.key,
      scope: input.scope,
      organizationId: organizationId ?? undefined,
    }, {actorId, tenantId: organizationId ?? undefined, correlationId: ctx.requestId})
    this.invalidate(input.key)
    return {key: input.key, value: this.decode(record!, definition), source: input.scope}
  }

  async resolve(userId: string, key: string, options: {deviceId?: string | null; organizationId?: string | null; module?: string | null} = {}): Promise<SettingResolution> {
    await assertCapability(this.deps, "preferences")
    const definition = this.definitions.get(key)
    if (definition) {
      const explicitlyRequested = options.deviceId || options.organizationId || options.module
      if (!explicitlyRequested && !definition.allowedScopes.includes("user") && !definition.allowedScopes.includes("default")) {
        // still resolvable through a broader scope below
      }
    }
    const cacheKey = `${userId}|${key}|${options.deviceId ?? ""}|${options.organizationId ?? ""}|${options.module ?? ""}`
    const cached = this.cache.get(cacheKey)
    if (cached && cached.expiresAt > Date.now()) return cached.value

    let resolution: SettingResolution | undefined
    if (options.deviceId) {
      const row = await this.adapter.userPreferences.findOne({
        userId,
        key,
        deviceId: options.deviceId,
        status: "active",
      })
      if (row) resolution = {key, value: this.decode(row, definition), source: "device"}
    }
    if (!resolution) {
      const row = await this.adapter.userPreferences.findOne({
        userId,
        key,
        deviceId: null,
        status: "active",
      })
      if (row) resolution = {key, value: this.decode(row, definition), source: "user"}
    }
    if (!resolution && options.organizationId) {
      const row = await this.adapter.organizationPreferences.findOne({
        organizationId: options.organizationId,
        key,
        status: "active",
      })
      if (row) resolution = {key, value: this.decode(row, definition), source: "organization"}
    }
    if (!resolution && options.module) {
      const row = await this.adapter.settings.findOne({
        key,
        scope: "module",
        module: options.module,
        status: "active",
      })
      if (row) resolution = {key, value: this.decode(row, definition), source: "module"}
    }
    if (!resolution) {
      const row = await this.adapter.settings.findOne({
        key,
        scope: "user",
        userId,
        status: "active",
      })
      if (row) resolution = {key, value: this.decode(row, definition), source: "user"}
    }
    if (!resolution) {
      resolution = {
        key,
        value: definition?.isSecret ? "[secret]" : definition?.defaultValue ?? null,
        source: "default",
      }
    }
    this.cache.set(cacheKey, {expiresAt: Date.now() + 5_000, value: resolution})
    return resolution
  }

  async listUserPreferences(userId: string, organizationId?: string | null, deviceId?: string | null): Promise<SettingResolution[]> {
    const rows = await this.adapter.userPreferences.findMany({userId, status: "active"}, {orderBy: "key"})
    const keys = [...new Set(rows.map(row => row.key))]
    const output: SettingResolution[] = []
    for (const key of keys) {
      output.push(await this.resolve(userId, key, {organizationId, deviceId}))
    }
    return output
  }

  async listOrganizationPreferences(organizationId: string): Promise<SettingResolution[]> {
    const rows = await this.adapter.organizationPreferences.findMany({organizationId, status: "active"}, {orderBy: "key"})
    return rows.map(row => {
      const definition = this.definitions.get(row.key)
      return {key: row.key, value: this.decode(row, definition), source: "organization" as const}
    })
  }

  async listResolvedSettings(userId: string, organizationId?: string | null, deviceId?: string | null): Promise<SettingResolution[]> {
    const keys = new Set<string>(this.definitions.keys())
    for (const row of await this.adapter.userPreferences.findMany({userId, status: "active"})) keys.add(row.key)
    if (organizationId) {
      for (const row of await this.adapter.organizationPreferences.findMany({organizationId, status: "active"})) keys.add(row.key)
    }
    const output: SettingResolution[] = []
    for (const key of [...keys].sort()) output.push(await this.resolve(userId, key, {organizationId, deviceId}))
    return output
  }

  async deletePreference(userId: string, key: string, options: {deviceId?: string | null} = {}, ctx: Record<string, any> = {}): Promise<void> {
    const rows = await this.adapter.userPreferences.findMany({
      userId,
      key,
      ...(options.deviceId !== undefined ? {deviceId: options.deviceId} : {}),
      status: "active",
    })
    for (const row of rows) {
      await this.adapter.userPreferences.update(row.id, {status: "deleted", deletedAt: iso(this.deps.now())})
    }
    await recordAudit(this.deps, {type: "auth.preference.deleted", actorId: userId, metadata: {key}}, ctx)
    this.invalidate(key)
  }

  async reset(userId: string, options: {deviceId?: string | null; organizationId?: string | null} = {}, ctx: Record<string, any> = {}): Promise<void> {
    const where: Partial<AuthUserPreference> = {userId}
    if (options.deviceId !== undefined) where.deviceId = options.deviceId
    const rows = await this.adapter.userPreferences.findMany(where)
    for (const row of rows) await this.adapter.userPreferences.update(row.id, {status: "deleted"})
    if (options.organizationId) {
      const orgRows = await this.adapter.organizationPreferences.findMany({organizationId: options.organizationId})
      for (const row of orgRows) await this.adapter.organizationPreferences.update(row.id, {status: "deleted"})
    }
    await recordAudit(this.deps, {
      type: "auth.preference.reset",
      actorId: userId,
      metadata: {deviceId: options.deviceId, organizationId: options.organizationId},
    }, ctx)
    this.invalidate()
  }

  async sync(userId: string, entries: Array<{key: string; value: unknown; deviceId?: string | null; updatedAt?: string}>, organizationId?: string | null, ctx: Record<string, any> = {}): Promise<SettingResolution[]> {
    const output: SettingResolution[] = []
    for (const entry of entries) {
      const existing = await this.adapter.userPreferences.findOne({
        userId,
        key: entry.key,
        deviceId: entry.deviceId ?? null,
      })
      if (existing && entry.updatedAt && existing.updatedAt > entry.updatedAt) {
        output.push(await this.resolve(userId, entry.key, {deviceId: entry.deviceId, organizationId}))
        continue
      }
      output.push(await this.setUserPreference(userId, entry.key, entry.value, {
        deviceId: entry.deviceId ?? null,
        tenantId: organizationId ?? null,
      }, ctx))
    }
    return output
  }

  async export(userId: string, organizationId?: string | null): Promise<Record<string, unknown>> {
    const preferences = await this.listUserPreferences(userId, organizationId)
    const settings = (await this.listResolvedSettings(userId, organizationId)).filter(item => item.source === "user" || item.source === "device")
    const clean = (items: SettingResolution[]) => Object.fromEntries(items.map(item => [item.key, item.value]))
    return {
      version: 1,
      exportedAt: iso(this.deps.now()),
      preferences: clean(preferences),
      settings: clean(settings),
      lastOrganizationId: (await this.adapter.users.findById(userId))?.lastOrganizationId ?? null,
    }
  }

  async import(userId: string, document: {preferences?: Record<string, unknown>; settings?: Record<string, unknown>}, organizationId?: string | null, ctx: Record<string, any> = {}): Promise<SettingResolution[]> {
    const output: SettingResolution[] = []
    for (const [key, value] of Object.entries(document.preferences ?? {})) {
      output.push(await this.setUserPreference(userId, key, value, {tenantId: organizationId ?? null}, ctx))
    }
    for (const [key, value] of Object.entries(document.settings ?? {})) {
      const definition = this.definitions.get(key)
      if (!definition) continue
      output.push(await this.setUserPreference(userId, key, value, {tenantId: organizationId ?? null}, ctx))
    }
    return output
  }

  async lastOrganization(userId: string): Promise<{organizationId: string | null}> {
    const user = await this.adapter.users.findById(userId)
    return {organizationId: user?.lastOrganizationId ?? null}
  }

  async setLastOrganization(userId: string, organizationId: string, ctx: Record<string, any> = {}): Promise<SettingResolution> {
    if (!this.organizations) throw new AuthError(AUTH_ERRORS.CAPABILITY_UNKNOWN, {capability: "organizations"})
    await this.organizations.switchOrganization(userId, organizationId, ctx)
    return {key: "privacy.last-organization", value: organizationId, source: "user"}
  }

  async secretFingerprint(value: unknown): Promise<string> {
    return sha256(JSON.stringify(value))
  }
}
