import fs from "node:fs"
import path from "node:path"
import crypto from "node:crypto"
import {
  CANONICAL_ENTITIES,
  DEFAULT_ARTIFACTS,
  ENTITY_ARTIFACTS,
  GENERATOR_VERSION,
  MODEL_VERSION,
  type CanonicalEntity,
  type CanonicalField,
  type EntityArtifact,
  type GenerationOptions,
  type GenerationPlan,
  type GeneratedFilePlan,
} from "./model.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {normalizeCapability, resolveCapabilities} from "../config.ts"
import type {CapabilityId, CapabilityInput} from "../types.ts"

export const MANIFEST_FILE = "raiton-auth.persistence.json"
const GENERATED_START = "/* @raiton-auth-generated:start */"
const GENERATED_END = "/* @raiton-auth-generated:end */"
const EXTENSION_START = "// @raiton-auth-extension:start"
const EXTENSION_END = "// @raiton-auth-extension:end"

export interface PersistenceManifest {
  schemaVersion: number
  generatorVersion: string
  orm: GenerationOptions["orm"]
  dialect: GenerationOptions["dialect"]
  tablePrefix: string
  tenantStrategy: string
  capabilities: string[]
  entities: Array<{
    name: string
    table: string
    artifacts: EntityArtifact[]
    files: Array<{path: string; hash: string}>
  }>
  generatedAt: string
}

export interface ManifestReadResult {
  manifest: PersistenceManifest | null
  error?: string
}

function sha256(value: string): string {
  return `sha256:${crypto.createHash("sha256").update(value).digest("hex")}`
}

function snake(value: string): string {
  return value
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .toLowerCase()
    .replace(/^auth_/, "")
}

function pascal(value: string): string {
  return value
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1))
    .join("")
}

function typeScriptType(field: CanonicalField): string {
  switch (field.type) {
    case "uuid": return "string"
    case "string": return "string"
    case "text": return "string"
    case "number": return "number"
    case "boolean": return "boolean"
    case "timestamp": return "string"
    case "json": return "unknown"
    case "enum": return "string"
    default: return "unknown"
  }
}

function sqlType(field: CanonicalField, dialect: GenerationOptions["dialect"]): string {
  const map: Record<string, Record<GenerationOptions["dialect"], string>> = {
    uuid: {postgres: "uuid", mysql: "char(36)", sqlite: "text"},
    string: {postgres: "varchar(255)", mysql: "varchar(255)", sqlite: "text"},
    text: {postgres: "text", mysql: "text", sqlite: "text"},
    number: {postgres: "numeric(12,2)", mysql: "decimal(12,2)", sqlite: "numeric"},
    boolean: {postgres: "boolean", mysql: "boolean", sqlite: "integer"},
    timestamp: {postgres: "timestamptz", mysql: "datetime(3)", sqlite: "text"},
    json: {postgres: "jsonb", mysql: "json", sqlite: "text"},
    enum: {postgres: "varchar(64)", mysql: "varchar(64)", sqlite: "text"},
  }
  return map[field.type]?.[dialect] ?? "text"
}

function header(entity: CanonicalEntity, artifact: EntityArtifact, options: GenerationOptions): string {
  return [
    "/**",
    " * @raiton-auth-generated",
    ` * artifact: ${artifact}`,
    ` * entity: ${entity.name}`,
    ` * capability: ${entity.capability}`,
    ` * orm: ${options.orm}`,
    ` * dialect: ${options.dialect}`,
    ` * schema-version: ${MODEL_VERSION}`,
    ` * generator-version: ${GENERATOR_VERSION}`,
    " * Do not edit inside the generated block.",
    " * The @raiton-auth-extension zone is preserved across regenerations.",
    " */",
  ].join("\n")
}

function extensionZone(): string {
  return [
    EXTENSION_START,
    "// Ajoutez ici vos méthodes, hooks et adaptateurs. Cette zone est conservée.",
    EXTENSION_END,
  ].join("\n")
}

function generatedBlock(entity: CanonicalEntity, artifact: EntityArtifact, options: GenerationOptions, body: string): string {
  const content = `${header(entity, artifact, options)}\n${GENERATED_START}\n${body}\n${GENERATED_END}\n\n${extensionZone()}\n`
  return content
}

function prismaModel(entity: CanonicalEntity, options: GenerationOptions): string {
  const lines: string[] = []
  lines.push(`model ${entity.name} {`)
  for (const field of visibleFields(entity, options)) {
    const prismaType = field.type === "uuid" ? "String"
      : field.type === "string" || field.type === "text" || field.type === "enum" ? "String"
        : field.type === "number" ? "Decimal"
          : field.type === "boolean" ? "Boolean"
            : field.type === "timestamp" ? "DateTime"
              : "Json"
    const attrs: string[] = []
    if (field.name === "id") attrs.push("@id", "@default(uuid())")
    if (field.unique) attrs.push("@unique")
    if (field.index) attrs.push(`@index`)
    if (field.nullable) attrs.push("?")
    if (field.default !== undefined) attrs.push(`@default(${JSON.stringify(field.default)})`)
    lines.push(`  ${field.name.replace(/_([a-z])/g, (_, c) => c.toUpperCase())} ${prismaType}${field.nullable ? "?" : ""} ${attrs.join(" ")}`.trimEnd())
  }
  lines.push(`  @@map("${options.tablePrefix ?? "auth_"}${entity.table.replace(/^auth_/, "")}")`)
  if (entity.constraints.length) {
    lines.push(`  // constraints: ${entity.constraints.join(", ")}`)
  }
  lines.push("}")
  return lines.join("\n")
}

function visibleFields(entity: CanonicalEntity, options: GenerationOptions): CanonicalField[] {
  if ((options.tenantStrategy ?? "row") === "row") return entity.fields
  return entity.fields.filter(field => field.name !== "tenant_id")
}

function schemaBody(entity: CanonicalEntity, options: GenerationOptions): string {
  if (options.orm === "prisma") return prismaModel(entity, options)
  const columns = visibleFields(entity, options).map(field =>
    `  ${field.name}: {type: "${sqlType(field, options.dialect)}"${field.nullable ? ", nullable: true" : ""}${field.unique ? ", unique: true" : ""}${field.reference ? `, references: "${field.reference}"` : ""}}`,
  ).join(",\n")
  return [
    `// Schema fragment for ${entity.name} (${options.orm}/${options.dialect}).`,
    `export const table = "${options.tablePrefix ?? "auth_"}${entity.table.replace(/^auth_/, "")}"`,
    "export const columns = {",
    columns,
    "}",
    `export const constraints = ${JSON.stringify(entity.constraints, null, 2)}`,
    `export const indexes = ${JSON.stringify(entity.indexes, null, 2)}`,
  ].join("\n")
}

function modelBody(entity: CanonicalEntity, options: GenerationOptions): string {
  const fields = visibleFields(entity, options).map(field =>
    `  ${field.name.replace(/_([a-z])/g, (_, c) => c.toUpperCase())}${field.nullable ? "?" : ""}: ${typeScriptType(field)}${field.default !== undefined ? "" : ""}`,
  ).join("\n")
  return `export interface ${entity.name} {\n${fields}\n}`
}

function repositoryBody(entity: CanonicalEntity, options: GenerationOptions): string {
  const varName = `${snake(entity.name)}Repository`
  const table = `${options.tablePrefix ?? "auth_"}${entity.table.replace(/^auth_/, "")}`
  const tenantScoped = (entity.scope === "T" || entity.scope === "O") && (options.tenantStrategy ?? "row") === "row"
  return [
    `import type { ${entity.name} } from "${importPath(entity, "repository", options)}"`,
    "",
    "export interface RepositoryContext { tenantId?: string | null; userId?: string | null }",
    "",
    `export class ${entity.name}Repository {`,
    `  constructor(private readonly db: any) {}`,
    "",
    `  async findById(id: string, ctx: RepositoryContext = {}): Promise<${entity.name} | null> {`,
    `    return this.db.table("${table}").where({id${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).first()`,
    "  }",
    "",
    `  async findOne(where: Record<string, unknown> = {}, ctx: RepositoryContext = {}): Promise<${entity.name} | null> {`,
    `    return this.db.table("${table}").where({...where${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).first()`,
    "  }",
    "",
    `  async findMany(where: Record<string, unknown> = {}, ctx: RepositoryContext = {}): Promise<${entity.name}[]> {`,
    `    return this.db.table("${table}").where({...where${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}})`,
    "  }",
    "",
    `  async count(where: Record<string, unknown> = {}, ctx: RepositoryContext = {}): Promise<number> {`,
    `    return this.db.table("${table}").where({...where${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).count()`,
    "  }",
    "",
    `  async create(data: Partial<${entity.name}>, ctx: RepositoryContext = {}): Promise<${entity.name}> {`,
    `    return this.db.table("${table}").insert({...data${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).returning("*")`,
    "  }",
    "",
    `  async update(id: string, patch: Partial<${entity.name}>, ctx: RepositoryContext = {}): Promise<${entity.name} | null> {`,
    `    const rows = await this.db.table("${table}").where({id${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).update(patch).returning("*")`,
    "    return rows[0] ?? null",
    "  }",
    "",
    "  async delete(id: string, ctx: RepositoryContext = {}): Promise<boolean> {",
    entity.softDelete
      ? `    const rows = await this.db.table("${table}").where({id${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).update({deleted_at: new Date()}).returning("id")`
      : `    const rows = await this.db.table("${table}").where({id${tenantScoped ? ", tenant_id: ctx.tenantId ?? null" : ""}}).delete().returning("id")`,
    "    return rows.length > 0",
    "  }",
    "",
    "  // Business rules declared by the canonical model but left to the application.",
    `  async notImplemented(operation: string): Promise<never> {`,
    `    throw Object.assign(new Error("AUTH_ADAPTER_OPERATION_NOT_IMPLEMENTED: ${entity.name}." + operation), {code: "AUTH_ADAPTER_OPERATION_NOT_IMPLEMENTED"})`,
    "  }",
    "}",
    "",
    `export const create${entity.name}Repository = (db: any) => new ${entity.name}Repository(db)`,
    void varName,
  ].join("\n")
}

function mapperBody(entity: CanonicalEntity, options: GenerationOptions): string {
  return [
    `import type { ${entity.name} } from "${importPath(entity, "mapper", options)}"`,
    "",
    `export function map${entity.name}(row: any): ${entity.name} {`,
    "  return {...row}",
    "}",
    "",
    `export function toRow${entity.name}(value: Partial<${entity.name}>): Record<string, unknown> {`,
    "  return {...value}",
    "}",
  ].join("\n")
}

function factoryBody(entity: CanonicalEntity, options: GenerationOptions): string {
  const fields = entity.fields
    .filter(field => field.name !== "id" && field.name !== "created_at" && field.name !== "updated_at")
    .map(field => `    ${field.name.replace(/_([a-z])/g, (_, c) => c.toUpperCase())}: ${field.default !== undefined ? JSON.stringify(field.default) : field.nullable ? "null" : field.type === "number" ? "0" : field.type === "boolean" ? "false" : "\"\""},`)
    .join("\n")
  return [
    `import crypto from "node:crypto"`,
    `import type { ${entity.name} } from "${importPath(entity, "factory", options)}"`,
    "",
    `export function make${entity.name}(overrides: Partial<${entity.name}> = {}): ${entity.name} {`,
    "  return {",
    "    id: crypto.randomUUID(),",
    "    createdAt: new Date().toISOString(),",
    "    updatedAt: new Date().toISOString(),",
    fields,
    "    ...overrides,",
    "  } as unknown as " + entity.name,
    "}",
  ].join("\n")
}

function migrationBody(entity: CanonicalEntity, options: GenerationOptions): string {
  const table = `${options.tablePrefix ?? "auth_"}${entity.table.replace(/^auth_/, "")}`
  if (options.orm === "prisma") {
    return `// Plan délégué à Prisma : appliquer le fragment ${entity.name} puis\n// exécuter \`prisma migrate diff\` / \`prisma migrate dev\`.\nexport const migration = ${JSON.stringify({entity: entity.name, table, additive: true, destructive: false}, null, 2)}`
  }
  return [
    `// Migration additive pour ${entity.name} (${options.dialect}).`,
    `export const migration = {`,
    `  name: "${entity.name}",`,
    `  table: "${table}",`,
    `  destructive: false,`,
    `  up: async (schema: any) => {`,
    `    await schema.createTable("${table}", (table: any) => {`,
    ...entity.fields.map(field =>
      `      table.column("${field.name}", "${sqlType(field, options.dialect)}"${field.nullable ? ".nullable()" : ""})`,
    ),
    "    })",
    "  },",
    `  down: async (schema: any) => {`,
    `    await schema.dropTable("${table}")`,
    "  },",
    "}",
  ].join("\n")
}

const ADAPTER_PROPERTIES: Record<string, string> = {
  AuthUser: "users",
  AuthUserPhone: "phones",
  AuthCredential: "credentials",
  AuthCredentialHistory: "credentialHistory",
  AuthDevice: "devices",
  AuthSession: "sessions",
  AuthRefreshToken: "refreshTokens",
  AuthOrganization: "organizations",
  AuthMembership: "memberships",
  AuthInvitation: "invitations",
  AuthApiKey: "apiKeys",
  AuthOrganizationCapability: "organizationCapabilities",
  AuthRole: "roles",
  AuthRoleAssignment: "roleAssignments",
  AuthModule: "modules",
  AuthAccessDecision: "accessDecisions",
  AuthUserPreference: "userPreferences",
  AuthOrganizationPreference: "organizationPreferences",
  AuthSetting: "settings",
  AuthSyncConflict: "syncConflicts",
  AuthOtpChallenge: "otpChallenges",
  AuthMfaFactor: "mfaFactors",
  AuthWebAuthnCredential: "webauthnCredentials",
  AuthRecoveryCode: "recoveryCodes",
  AuthOAuthClient: "oauthClients",
  AuthOAuthScope: "oauthScopes",
  AuthOAuthAuthorizationCode: "oauthCodes",
  AuthOAuthToken: "oauthTokens",
  AuthOAuthConsent: "oauthConsents",
  AuthIdentityProvider: "identityProviders",
  AuthLegalDocument: "legalDocuments",
  AuthConsent: "consents",
  AuthPrivacyRequest: "privacyRequests",
  AuthPrivacyRequestEvent: "privacyRequestEvents",
  AuthRetentionPolicy: "retentionPolicies",
  AuthAuditEvent: "auditEvents",
  AuthUserActivity: "activities",
  AuthSecurityNotification: "securityNotifications",
  AuthUserProfile: "userProfiles",
  AuthPermission: "permissions",
  AuthRolePermission: "rolePermissions",
}

function adapterBody(entities: CanonicalEntity[], options: GenerationOptions): string {
  const imports = entities.map(entity =>
    `import {${entity.name}Repository} from "./repositories/${snake(entity.name)}.repository.ts"`,
  ).join("\n")
  const properties = entities.map(entity => {
    const property = ADAPTER_PROPERTIES[entity.name] ?? `${entity.name.charAt(0).toLowerCase()}${entity.name.slice(1)}`
    return `  readonly ${property} = new ${entity.name}Repository(this.db)`
  }).join("\n")
  return [
    imports,
    "",
    "/**",
    " * Generated adapter assembly.",
    " * The connection and transaction come from the Raiton ORM kit; this class",
    " * only assembles the generated repositories. Missing capabilities are not",
    " * simulated: `doctor` reports them.",
    " */",
    `export class ${pascal(options.orm)}AuthAdapter {`,
    `  readonly name = ${JSON.stringify(options.orm)}`,
    "  readonly capabilities = " + JSON.stringify([...new Set(entities.map(entity => entity.capability))]) + " as const",
    "  readonly isolation = " + JSON.stringify(options.tenantStrategy ?? "row") + " as const",
    "  constructor(private readonly db: any) {}",
    properties,
    "  async transaction<T>(work: () => Promise<T>): Promise<T> {",
    "    return this.db.transaction ? this.db.transaction(work) : work()",
    "  }",
    "}",
    "",
    `export const create${pascal(options.orm)}AuthAdapter = (db: any) => new ${pascal(options.orm)}AuthAdapter(db)`,
    "export default create" + pascal(options.orm) + "AuthAdapter",
  ].join("\n")
}

export function artifactPath(entity: CanonicalEntity, artifact: EntityArtifact, options: GenerationOptions): string {
  const root = options.out ?? "source"
  const file = snake(entity.name)
  switch (artifact) {
    case "schema":
      return options.orm === "prisma"
        ? `prisma/auth/${file}.prisma`
        : `${root}/database/auth/schema/${file}.ts`
    case "model":
    case "entity":
      return `${root}/database/auth/entities/${file}.ts`
    case "repository":
      return `${root}/auth/persistence/${options.orm}/repositories/${snake(entity.name)}.repository.ts`
    case "migration":
      return `${root}/database/auth/migrations/20261201000000_raiton_auth_${entity.capability}_${file}.ts`
    case "mapper":
      return `${root}/auth/persistence/${options.orm}/mappers/${snake(entity.name)}.mapper.ts`
    case "factory":
      return `${root}/auth/persistence/${options.orm}/factories/${snake(entity.name)}.factory.ts`
    case "adapter":
      return `${root}/auth/persistence/${options.orm}/adapter.ts`
    default:
      return `${root}/database/auth/${file}.ts`
  }
}

function importPath(entity: CanonicalEntity, from: EntityArtifact, options: GenerationOptions): string {
  const target = artifactPath(entity, "model", options)
  const source = artifactPath(entity, from, options)
  const relative = path.relative(path.dirname(source), target).replace(/\\/g, "/")
  return relative.startsWith(".") ? relative : `./${relative}`
}

function artifactBody(entity: CanonicalEntity, artifact: EntityArtifact, options: GenerationOptions): string {
  switch (artifact) {
    case "schema": return schemaBody(entity, options)
    case "model":
    case "entity": return modelBody(entity, options)
    case "repository": return repositoryBody(entity, options)
    case "migration": return migrationBody(entity, options)
    case "mapper": return mapperBody(entity, options)
    case "factory": return factoryBody(entity, options)
    default: return ""
  }
}

function exists(file: string): boolean {
  try {
    return fs.existsSync(file) && fs.statSync(file).isFile()
  } catch {
    return false
  }
}

export function extractGenerated(content: string): string | null {
  const start = content.indexOf(GENERATED_START)
  const end = content.indexOf(GENERATED_END)
  if (start < 0 || end < 0 || end <= start) return null
  return content.slice(start + GENERATED_START.length, end).trim()
}

export function extractExtension(content: string): string {
  const start = content.indexOf(EXTENSION_START)
  const end = content.indexOf(EXTENSION_END)
  if (start < 0 || end < 0 || end <= start) return extensionZone()
  return content.slice(start, end + EXTENSION_END.length)
}

export function readManifest(workdir: string, file = MANIFEST_FILE): ManifestReadResult {
  const target = path.isAbsolute(file) ? file : path.join(workdir, file)
  if (!exists(target)) return {manifest: null}
  try {
    const parsed = JSON.parse(fs.readFileSync(target, "utf-8"))
    if (!parsed || typeof parsed !== "object" || typeof parsed.schemaVersion !== "number") {
      return {manifest: null, error: "Manifeste invalide"}
    }
    return {manifest: parsed as PersistenceManifest}
  } catch (error) {
    return {manifest: null, error: `Manifeste illisible: ${(error as any)?.message ?? error}`}
  }
}

export function selectEntities(options: GenerationOptions): CanonicalEntity[] {
  const active = new Set<CapabilityId>(resolveCapabilities(options.capabilities))
  let entities = CANONICAL_ENTITIES.filter(entity => active.has(entity.capability))
  if (options.entities?.length) {
    const requested = new Set(options.entities.map(name => name.toLowerCase()))
    const selected = entities.filter(entity =>
      requested.has(entity.name.toLowerCase()) || requested.has(entity.table.toLowerCase()),
    )
    const unknown = [...requested].filter(name =>
      !entities.some(entity => entity.name.toLowerCase() === name || entity.table.toLowerCase() === name),
    )
    if (unknown.length) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
        field: "entity",
        unknown,
        hint: "Vérifiez la capacité active et le nom canonique.",
      })
    }
    entities = selected
  }
  if (options.exclude?.length) {
    const excluded = new Set(options.exclude.map(name => name.toLowerCase()))
    entities = entities.filter(entity =>
      !excluded.has(entity.name.toLowerCase()) && !excluded.has(entity.table.toLowerCase()),
    )
  }
  for (const entity of entities) {
    for (const dependency of entity.dependencies) {
      if (!entities.some(candidate => candidate.name === dependency) && !active.has("foundation")) {
        // dependencies are warnings, not hard failures: a partial generation
        // may intentionally target an existing dependency.
      }
    }
  }
  return entities
}

export function buildPlan(options: GenerationOptions): GenerationPlan {
  const normalized: GenerationOptions = {...options, capabilities: resolveCapabilities(options.capabilities)}
  return buildNormalizedPlan(normalized)
}

function buildNormalizedPlan(options: GenerationOptions): GenerationPlan {
  const artifacts = (options.artifacts?.length ? options.artifacts : DEFAULT_ARTIFACTS)
  const unknown = artifacts.filter(artifact => !ENTITY_ARTIFACTS.includes(artifact))
  if (unknown.length) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
      field: "artifact",
      unknown,
      available: ENTITY_ARTIFACTS,
    })
  }
  const entities = selectEntities(options)
  const files: GeneratedFilePlan[] = []
  const warnings: string[] = []
  const manifest = readManifest(options.workdir).manifest
  const manifestHashes = new Map<string, string>(
    manifest?.entities.flatMap(entry => entry.files.map(file => [file.path, file.hash] as const)) ?? [],
  )
  for (const entity of entities) {
    for (const artifact of [...new Set(artifacts)]) {
      if (artifact === "adapter") continue
      const relative = artifactPath(entity, artifact, options)
      const body = artifactBody(entity, artifact, options)
      if (!body) continue
      const content = generatedBlock(entity, artifact, options, body)
      const absolute = path.join(options.workdir, relative)
      const status = fileStatus(absolute, content, options.mode ?? "create", manifestHashes.get(relative))
      if (status === "conflict") warnings.push(`${relative}: fichier existant non marqué ou dérive détectée`)
      files.push({
        path: relative,
        entity: entity.name,
        artifact,
        capability: entity.capability,
        content,
        hash: sha256(extractGenerated(content) ?? content),
        status,
      })
    }
  }
  if (artifacts.includes("adapter") && entities.length) {
    const relative = artifactPath(entities[0], "adapter", options)
    const content = generatedBlock(entities[0], "adapter", options, adapterBody(entities, options))
    const absolute = path.join(options.workdir, relative)
    files.push({
      path: relative,
      entity: "adapter",
      artifact: "adapter",
      capability: entities[0].capability,
      content,
      hash: sha256(extractGenerated(content) ?? content),
      status: fileStatus(absolute, content, options.mode ?? "create", manifestHashes.get(relative)),
    })
  }
  return {
    schemaVersion: MODEL_VERSION,
    generatorVersion: GENERATOR_VERSION,
    orm: options.orm,
    dialect: options.dialect,
    tablePrefix: options.tablePrefix ?? "auth_",
    tenantStrategy: options.tenantStrategy ?? "row",
    capabilities: [...new Set(entities.map(entity => entity.capability))],
    entities: entities.map(entity => entity.name),
    artifacts: [...new Set(artifacts)],
    files,
    warnings,
  }
}

function fileStatus(absolute: string, content: string, mode: GenerationOptions["mode"], manifestHash?: string): GeneratedFilePlan["status"] {
  if (!exists(absolute)) return "create"
  if (mode === "force" || mode === "adopt") return "update"
  const existing = fs.readFileSync(absolute, "utf-8")
  const generated = extractGenerated(existing)
  if (!generated) return "conflict"
  if (mode === "patch") {
    if (manifestHash && sha256(generated) !== manifestHash) return "conflict"
    return "update"
  }
  if (mode === "check") {
    return manifestHash && sha256(generated) === manifestHash ? "ignore" : "conflict"
  }
  return extractGenerated(content) === generated ? "ignore" : "conflict"
}

export interface ApplyPlanResult {
  applied: GeneratedFilePlan[]
  ignored: GeneratedFilePlan[]
  conflicts: GeneratedFilePlan[]
  manifest?: PersistenceManifest
}

export function applyPlan(options: GenerationOptions, plan: GenerationPlan, dryRun = false): ApplyPlanResult {
  const mode = options.mode ?? "create"
  const applied: GeneratedFilePlan[] = []
  const ignored: GeneratedFilePlan[] = []
  const conflicts: GeneratedFilePlan[] = []
  const manifestFiles: PersistenceManifest["entities"] = []
  for (const file of plan.files) {
    if (file.status === "conflict") {
      conflicts.push(file)
      continue
    }
    if (file.status === "ignore") {
      ignored.push(file)
      const existing = path.join(options.workdir, file.path)
      if (exists(existing)) {
        const content = fs.readFileSync(existing, "utf-8")
        manifestFiles.push({
          name: file.entity,
          table: "",
          artifacts: [file.artifact],
          files: [{path: file.path, hash: sha256(extractGenerated(content) ?? content)}],
        })
      }
      continue
    }
    let content = file.content
    const absolute = path.join(options.workdir, file.path)
    if (exists(absolute) && mode === "patch") {
      const existing = fs.readFileSync(absolute, "utf-8")
      const extension = extractExtension(existing)
      content = content.replace(extensionZone(), extension)
    }
    if (!dryRun) {
      fs.mkdirSync(path.dirname(absolute), {recursive: true})
      fs.writeFileSync(absolute, content, "utf-8")
    }
    applied.push({...file, content})
    manifestFiles.push({
      name: file.entity,
      table: "",
      artifacts: [file.artifact],
      files: [{path: file.path, hash: file.hash}],
    })
  }
  let manifest: PersistenceManifest | undefined
  if (!dryRun && applied.length) {
    const byEntity = new Map<string, PersistenceManifest["entities"][number]>()
    for (const entry of manifestFiles) {
      const current = byEntity.get(entry.name) ?? {
        name: entry.name,
        table: "",
        artifacts: [],
        files: [],
      }
      current.artifacts = [...new Set([...current.artifacts, ...entry.artifacts])]
      current.files.push(...entry.files)
      byEntity.set(entry.name, current)
    }
    for (const entity of CANONICAL_ENTITIES) {
      if (byEntity.has(entity.name)) byEntity.get(entity.name)!.table = entity.table
    }
    manifest = {
      schemaVersion: MODEL_VERSION,
      generatorVersion: GENERATOR_VERSION,
      orm: options.orm,
      dialect: options.dialect,
      tablePrefix: options.tablePrefix ?? "auth_",
      tenantStrategy: plan.tenantStrategy,
      capabilities: plan.capabilities,
      entities: [...byEntity.values()].sort((left, right) => left.name.localeCompare(right.name)),
      generatedAt: new Date().toISOString(),
    }
    fs.writeFileSync(
      path.join(options.workdir, MANIFEST_FILE),
      JSON.stringify(manifest, null, 2) + "\n",
      "utf-8",
    )
  }
  return {applied, ignored, conflicts, manifest}
}

export function checkAgainstManifest(workdir: string, plan: GenerationPlan): Array<{path: string; status: "missing" | "modified" | "ok"}> {
  const {manifest} = readManifest(workdir)
  const output: Array<{path: string; status: "missing" | "modified" | "ok"}> = []
  if (!manifest) return plan.files.map(file => ({path: file.path, status: "missing" as const}))
  const entries = new Map(manifest.entities.flatMap(entity => entity.files.map(file => [file.path, file.hash] as const)))
  for (const file of plan.files) {
    const expected = entries.get(file.path)
    const absolute = path.join(workdir, file.path)
    if (!exists(absolute)) {
      output.push({path: file.path, status: "missing"})
      continue
    }
    const content = fs.readFileSync(absolute, "utf-8")
    const hash = sha256(extractGenerated(content) ?? content)
    output.push({path: file.path, status: expected === hash ? "ok" : "modified"})
  }
  return output
}

export function generationCatalog(capabilities: CapabilityInput[], capability?: CapabilityInput): Array<{capability: CapabilityId; entities: Array<{name: string; table: string; artifacts: EntityArtifact[]; dependencies: string[]}>}> {
  const active = new Set<CapabilityId>(resolveCapabilities(capabilities))
  const requested = capability ? normalizeCapability(capability) : undefined
  const filtered = CANONICAL_ENTITIES.filter(entity => active.has(entity.capability) && (!requested || entity.capability === requested))
  const groups = new Map<CapabilityId, Array<{name: string; table: string; artifacts: EntityArtifact[]; dependencies: string[]}>>()
  for (const entity of filtered) {
    const list = groups.get(entity.capability) ?? []
    list.push({
      name: entity.name,
      table: entity.table,
      artifacts: [...ENTITY_ARTIFACTS],
      dependencies: entity.dependencies,
    })
    groups.set(entity.capability, list)
  }
  return [...groups.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([capabilityId, entities]) => ({capability: capabilityId, entities}))
}
