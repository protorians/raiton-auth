import fs from "node:fs"
import path from "node:path"
import {RaitonConfig} from "raiton/core"
import {CAPABILITY_DEFINITIONS, type AuthModuleConfigInput, type CapabilityId} from "../types.ts"
import {DEFAULT_AUTH_CONFIG, normalizeCapability, resolveAuthConfig, resolveCapabilities, validateSecrets} from "../config.ts"
import {AuthError, isAuthError, AUTH_ERRORS} from "../errors.ts"
import {
  buildPlan,
  applyPlan,
  checkAgainstManifest,
  generationCatalog,
  readManifest,
  MANIFEST_FILE,
} from "../persistence/generator.ts"
import {CANONICAL_ENTITIES, type EntityArtifact, type GenerationOptions, type GenerationPlan} from "../persistence/model.ts"
import {canPrompt, selectCapabilities} from "./prompt.ts"
import {
  cliKernel,
  configPath,
  ensureGitignore,
  loadModuleConfig,
  loadResolvedConfig,
  parseValue,
  projectExists,
  raitonProjectConfig,
  readRaitonJsonConfig,
  setDotPath,
  writeModuleConfig,
  writeRaitonJsonConfig,
} from "./runtime.ts"
import {authHealth} from "../plugin.ts"

export interface CliResult {
  code: number
  data?: unknown
  message?: string
}

const EXIT = {success: 0, usage: 1, prerequisite: 2, conflict: 3, diagnostic: 4, refused: 5, internal: 10}

function result(code: number, data?: unknown, message?: string): CliResult {
  return {code, data, message}
}

function errorResult(error: unknown): CliResult {
  if (isAuthError(error)) {
    const code = error.status === 409 ? EXIT.conflict
      : error.status === 500 ? EXIT.prerequisite
        : EXIT.refused
    return result(code, {error: true, ...error.toJSON()}, error.message)
  }
  const anyError = error as any
  if (anyError?.code === "AUTH_GENERATION_CONFLICT") return result(EXIT.conflict, {error: true, code: anyError.code, message: anyError.message}, anyError.message)
  return result(EXIT.internal, {error: true, code: "AUTH_INTERNAL_ERROR", message: anyError?.message ?? String(error)}, anyError?.message)
}

function list(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).flatMap(item => item.split(",")).map(item => item.trim()).filter(Boolean)
  if (typeof value === "string") return value.split(",").map(item => item.trim()).filter(Boolean)
  return []
}

function boolean(value: unknown, fallback = false): boolean {
  if (value === undefined) return fallback
  if (typeof value === "boolean") return value
  return String(value) === "true" || String(value) === "1"
}

function formatCapabilities(entries: Array<{
  id: string
  code: string
  label: string
  summary: string
  requires: string[]
  active: boolean
}>, configured: boolean): string {
  const lines = [
    `Capacités @raiton/auth${configured ? "" : " (configuration absente: valeurs par défaut)"}`,
    "",
  ]
  for (const entry of entries) {
    lines.push(`  ${entry.active ? "✓" : "·"} ${entry.id.padEnd(16)} ${entry.code}  ${entry.label}`)
    lines.push(`      ${entry.summary}`)
    if (entry.requires.length) lines.push(`      requiert: ${entry.requires.join(", ")}`)
  }
  lines.push("", "Sélection interactive: raiton auth capabilities select --apply")
  return lines.join("\n")
}

export class AuthCliService {
  constructor(private readonly workdir: string) {}

  private async moduleConfigOrThrow(): Promise<AuthModuleConfigInput> {
    const config = await loadModuleConfig(this.workdir)
    if (!config) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
        field: "raiton-auth.config.*",
        hint: "Exécutez `raiton-auth init` ou `bun raiton auth init`.",
      })
    }
    return config
  }

  async init(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      if (!projectExists(this.workdir)) {
        return result(EXIT.prerequisite, {error: true, code: "NOT_A_PROJECT"}, "package.json introuvable dans le répertoire courant.")
      }
      const existing = configPath(this.workdir)
      if (existing && !boolean(options.force) && !boolean(options.yes)) {
        return result(EXIT.conflict, {
          error: true,
          code: AUTH_ERRORS.GENERATION_CONFLICT.code,
          file: path.relative(this.workdir, existing),
        }, "Une configuration existe déjà. Relancez avec --yes ou --force pour la fusionner.")
      }
      const existingConfig = await loadModuleConfig(this.workdir)
      let capabilities: CapabilityId[]
      if (options.capabilities) {
        capabilities = resolveCapabilities(list(options.capabilities))
      } else if (canPrompt(options)) {
        const defaults = resolveCapabilities(existingConfig?.capabilities ?? DEFAULT_AUTH_CONFIG.capabilities)
        const selected = await selectCapabilities({
          mode: "init",
          active: defaults,
          validate: values => {
            resolveCapabilities(values)
          },
        })
        if (selected === null) {
          return result(EXIT.refused, {error: true, code: "SELECTION_CANCELLED"}, "Initialisation annulée.")
        }
        capabilities = resolveCapabilities(selected)
      } else {
        capabilities = resolveCapabilities(existingConfig?.capabilities ?? DEFAULT_AUTH_CONFIG.capabilities)
      }
      const raiton = await raitonProjectConfig(this.workdir)
      const orm = options.orm ?? (typeof raiton.orm === "string" ? raiton.orm : raiton.orm?.type)
      const dialect = options.dialect ?? "postgres"
      const mode = options.mode ?? "single"
      const config: AuthModuleConfigInput = {
        mode,
        capabilities,
        persistence: {
          orm: orm ?? undefined,
          dialect,
          directory: raiton.orm?.directory ?? "source/database",
          tablePrefix: "auth_",
          strategy: "row",
          manifest: MANIFEST_FILE,
        },
        ...(options.adapter && options.adapter !== "memory"
          ? {adapter: options.adapter}
          : {}),
      }
      const resolved = resolveAuthConfig({...(await loadModuleConfig(this.workdir) ?? {}), ...config})
      writeModuleConfig(this.workdir, config, true)
      const outputs: string[] = ["raiton-auth.config.json"]
      const cliManifest = path.join(this.workdir, "main.console.ts")
      if (!fs.existsSync(cliManifest) && !boolean(options.dryRun)) {
        fs.writeFileSync(cliManifest, [
          "import {defineCli} from \"raiton/core\"",
          "",
          "export default defineCli({",
          "  packages: [\"@raiton/auth\"],",
          "})",
          "",
        ].join("\n"), "utf-8")
        outputs.push("main.console.ts")
      } else if (fs.existsSync(cliManifest) && !fs.readFileSync(cliManifest, "utf-8").includes("@raiton/auth")) {
        outputs.push("main.console.ts (à compléter: packages: [\"@raiton/auth\"])")
      }
      if (boolean(options.withPersistence)) {
        const plan = buildPlan({
          workdir: this.workdir,
          orm: (orm ?? "generic") as GenerationOptions["orm"],
          dialect: dialect as GenerationOptions["dialect"],
          capabilities: resolved.capabilities,
          artifacts: ["schema", "model", "repository", "migration", "adapter"],
          mode: "create",
        })
        const applied = applyPlan({
          workdir: this.workdir,
          orm: (orm ?? "generic") as GenerationOptions["orm"],
          dialect: dialect as GenerationOptions["dialect"],
          capabilities: resolved.capabilities,
          artifacts: ["schema", "model", "repository", "migration", "adapter"],
          mode: "create",
        }, plan, boolean(options.dryRun))
        outputs.push(...applied.applied.map(file => file.path), MANIFEST_FILE)
      }
      const gitignore = ensureGitignore(this.workdir)
      if (gitignore.changed) outputs.push(".gitignore")
      return result(EXIT.success, {
        config: "raiton-auth.config.json",
        mode: resolved.mode,
        capabilities: resolved.capabilities,
        orm: orm ?? null,
        dialect,
        files: outputs,
        dryRun: boolean(options.dryRun),
      }, `Initialisation terminée. Capacités actives: ${capabilities.join(", ")}.`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async add(capabilities: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const current = await this.moduleConfigOrThrow()
      const active = resolveAuthConfig(current).capabilities
      let additions = capabilities.map(normalizeCapability)
      if (!additions.length) {
        if (!canPrompt(options)) {
          return result(EXIT.usage, {
            error: true,
            code: "CAPABILITY_REQUIRED",
            active,
            available: CAPABILITY_DEFINITIONS.map(definition => definition.id),
          }, `Indiquez au moins une capacité (${CAPABILITY_DEFINITIONS.map(definition => definition.id).join(", ")}), ou lancez la commande dans un terminal puis sélectionnez-les.`)
        }
        const selected = await selectCapabilities({
          mode: "add",
          active,
          validate: values => {
            resolveCapabilities([...active, ...values])
          },
        })
        if (selected === null) return result(EXIT.refused, {error: true, code: "SELECTION_CANCELLED"}, "Ajout annulé.")
        additions = selected
        if (!additions.length) return result(EXIT.success, {capabilities: active, added: []}, "Aucune capacité sélectionnée.")
      }
      const merged = resolveCapabilities([...active, ...additions])
      writeModuleConfig(this.workdir, {...current, capabilities: merged}, true)
      const data: Record<string, unknown> = {capabilities: merged, added: additions}
      if (boolean(options.withPersistence)) {
        const config = await loadResolvedConfig(this.workdir)
        const orm = (options.orm ?? config.persistence.orm ?? "generic") as GenerationOptions["orm"]
        const dialect = (options.dialect ?? config.persistence.dialect ?? "postgres") as GenerationOptions["dialect"]
        const artifacts: EntityArtifact[] = ["schema", "model", "repository", "migration", "adapter"]
        const plan = buildPlan({workdir: this.workdir, orm, dialect, capabilities: merged, artifacts, mode: "create"})
        const applied = applyPlan({workdir: this.workdir, orm, dialect, capabilities: merged, artifacts, mode: "create"}, plan, boolean(options.dryRun))
        data.files = applied.applied.map(file => file.path)
        data.conflicts = applied.conflicts.map(file => file.path)
      }
      return result(EXIT.success, data, `Capacités actives: ${merged.join(", ")}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async remove(capabilities: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const current = await this.moduleConfigOrThrow()
      const active = resolveAuthConfig(current).capabilities
      let removals = capabilities.map(normalizeCapability)
      if (!removals.length) {
        if (!canPrompt(options)) {
          return result(EXIT.usage, {
            error: true,
            code: "CAPABILITY_REQUIRED",
            active,
            removable: active.filter(capability => capability !== "foundation"),
          }, `Indiquez au moins une capacité à retirer (${active.filter(capability => capability !== "foundation").join(", ")}), ou lancez la commande dans un terminal puis sélectionnez-les.`)
        }
        const selected = await selectCapabilities({
          mode: "remove",
          active,
          validate: values => {
            if (values.includes("foundation")) throw new Error("La capacité foundation est toujours active et ne peut pas être retirée.")
            resolveCapabilities(active.filter(capability => !values.includes(capability)))
          },
        })
        if (selected === null) return result(EXIT.refused, {error: true, code: "SELECTION_CANCELLED"}, "Retrait annulé.")
        removals = selected
        if (!removals.length) return result(EXIT.success, {capabilities: active, removed: []}, "Aucune capacité sélectionnée.")
      }
      if (removals.includes("foundation")) {
        return result(EXIT.refused, {
          error: true,
          code: "CAPABILITY_REQUIRED",
          capability: "foundation",
        }, "La capacité foundation est toujours active et ne peut pas être retirée.")
      }
      const remove = new Set(removals)
      const remaining = resolveCapabilities(active.filter(capability => !remove.has(capability)))
      writeModuleConfig(this.workdir, {...current, capabilities: remaining}, true)
      const orphans = remaining.includes("privacy") ? [] : ["AuthAuditEvent"]
      return result(EXIT.success, {
        capabilities: remaining,
        removed: removals,
        dataPreserved: true,
        orphanArtifacts: orphans,
        warning: "Les tables et données sont conservées. Utilisez --with-persistence --force pour une suppression physique.",
      }, `Capacité retirée (${removals.join(", ")}). Aucune donnée supprimée.`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async capabilitiesList(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const moduleConfig = await loadModuleConfig(this.workdir)
      const active = moduleConfig
        ? resolveAuthConfig(moduleConfig).capabilities
        : resolveCapabilities(DEFAULT_AUTH_CONFIG.capabilities)
      const entries = CAPABILITY_DEFINITIONS.map(definition => ({
        id: definition.id,
        code: definition.code,
        label: definition.label,
        summary: definition.summary,
        requires: [...definition.requires],
        aliases: [...definition.aliases],
        active: active.includes(definition.id),
        service: definition.service,
        entities: CANONICAL_ENTITIES.filter(entity => entity.capability === definition.id).map(entity => entity.name),
      }))
      const visible = options.active ? entries.filter(entry => entry.active) : entries
      return result(EXIT.success, {
        configured: Boolean(moduleConfig),
        active,
        capabilities: visible,
      }, formatCapabilities(visible, Boolean(moduleConfig)))
    } catch (error) {
      return errorResult(error)
    }
  }

  async capabilitiesSelect(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      if (!canPrompt(options, true)) {
        return result(EXIT.usage, {
          error: true,
          code: "INTERACTIVE_REQUIRED",
          hint: "La sélection interactive nécessite un terminal. Utilisez `--capabilities` ou `add <nom>` en CI.",
        }, "Sélection interactive indisponible hors terminal.")
      }
      const moduleConfig = await loadModuleConfig(this.workdir)
      const active = moduleConfig
        ? resolveAuthConfig(moduleConfig).capabilities
        : resolveCapabilities(DEFAULT_AUTH_CONFIG.capabilities)
      const selected = await selectCapabilities({
        mode: "select",
        active,
        validate: values => {
          resolveCapabilities(values)
        },
      })
      if (selected === null) return result(EXIT.refused, {error: true, code: "SELECTION_CANCELLED"}, "Sélection annulée.")
      const resolved = resolveCapabilities(selected)
      if (options.apply) {
        writeModuleConfig(this.workdir, {...(moduleConfig ?? {}), capabilities: resolved}, true)
        return result(EXIT.success, {capabilities: resolved, applied: true}, `Capacités actives: ${resolved.join(", ")}`)
      }
      return result(EXIT.success, {capabilities: resolved, applied: false}, `Sélection: ${resolved.join(", ")} (relancez avec --apply pour l'écrire).`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async configure(action: string, key?: string, value?: string, options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const moduleConfig = await loadModuleConfig(this.workdir) ?? {}
      if (action === "list") {
        const resolved = resolveAuthConfig(moduleConfig)
        return result(EXIT.success, {module: moduleConfig, resolved})
      }
      if (action === "validate") {
        const resolved = resolveAuthConfig(moduleConfig)
        try {
          validateSecrets(resolved)
          return result(EXIT.success, {valid: true, capabilities: resolved.capabilities})
        } catch (error) {
          return errorResult(error)
        }
      }
      if (!key) return result(EXIT.usage, {error: true}, "Clé requise.")
      if (action === "get") {
        const resolved = resolveAuthConfig(moduleConfig)
        const actual = key.split(".").reduce((current: any, part) => current?.[part], resolved)
        return result(EXIT.success, {key, value: actual})
      }
      if (action === "set") {
        if (value === undefined) return result(EXIT.usage, {error: true}, "Valeur requise.")
        let parsed = parseValue(value)
        if (key === "capabilities") parsed = resolveCapabilities(list(parsed))
        if (key.startsWith("auth.") || key.startsWith("orm.")) {
          const raiton = readRaitonJsonConfig(this.workdir)
          if (!raiton) {
            return result(EXIT.prerequisite, {
              error: true,
              code: "RAITON_CONFIG_TS",
              hint: "Modifiez raiton.config.ts manuellement ou fournissez un raiton.config.json.",
            }, "La configuration Raiton n'est pas modifiable automatiquement.")
          }
          setDotPath(raiton.config, key, parsed)
          writeRaitonJsonConfig(raiton.file, raiton.config)
          return result(EXIT.success, {key, value: parsed, file: path.relative(this.workdir, raiton.file)})
        }
        setDotPath(moduleConfig as any, key, parsed)
        const resolved = resolveAuthConfig(moduleConfig)
        writeModuleConfig(this.workdir, moduleConfig, true)
        return result(EXIT.success, {key, value: parsed, file: "raiton-auth.config.json", capabilities: resolved.capabilities})
      }
      return result(EXIT.usage, {error: true}, `Action configure inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async generateList(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      const capability = options.capability ? normalizeCapability(String(options.capability)) : undefined
      return result(EXIT.success, {
        modelVersion: 1,
        capabilities: config.capabilities,
        catalog: generationCatalog(config.capabilities, capability),
      })
    } catch (error) {
      return errorResult(error)
    }
  }

  private async generationOptions(options: Record<string, any>): Promise<GenerationOptions> {
    const config = await loadResolvedConfig(this.workdir)
    const raiton = await raitonProjectConfig(this.workdir)
    const orm = (options.orm
      ?? config.persistence.orm
      ?? (typeof raiton.orm === "string" ? raiton.orm : raiton.orm?.type)
      ?? "generic") as GenerationOptions["orm"]
    if (!["prisma", "drizzle", "typeorm", "kysely", "sequelize", "generic"].includes(orm)) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "orm", value: orm})
    }
    const dialect = (options.dialect ?? config.persistence.dialect ?? "postgres") as GenerationOptions["dialect"]
    if (!["postgres", "mysql", "sqlite"].includes(dialect)) {
      throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "dialect", value: dialect})
    }
    const capabilities = options.capability
      ? resolveCapabilities(list(options.capability))
      : config.capabilities
    return {
      workdir: this.workdir,
      orm,
      dialect,
      capabilities,
      entities: list(options.entity),
      artifacts: list(options.artifact) as EntityArtifact[],
      exclude: list(options.exclude),
      tablePrefix: config.persistence.tablePrefix ?? "auth_",
      tenantStrategy: config.isolation,
      out: options.out ?? "source",
      mode: (options.mode ?? "create") as GenerationOptions["mode"],
    }
  }

  async generatePersistence(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const generation = await this.generationOptions(options)
      const plan = buildPlan(generation)
      if (options["dry-run"] || options.dryRun) {
        return result(EXIT.success, {plan, dryRun: true})
      }
      if (generation.mode === "check") {
        const files = checkAgainstManifest(this.workdir, plan)
        const drift = files.filter(file => file.status !== "ok")
        return result(drift.length ? EXIT.diagnostic : EXIT.success, {plan, files, drift}, drift.length ? "Dérive détectée." : "Aucune dérive.")
      }
      const applied = applyPlan(generation, plan, false)
      return result(
        applied.conflicts.length ? EXIT.conflict : EXIT.success,
        {
          plan,
          created: applied.applied.map(file => file.path),
          ignored: applied.ignored.map(file => file.path),
          conflicts: applied.conflicts.map(file => file.path),
          manifest: applied.manifest,
        },
        applied.conflicts.length ? "Conflits de génération détectés." : "Génération terminée.",
      )
    } catch (error) {
      return errorResult(error)
    }
  }

  async generateArtifact(kind: string, name: string, options: Record<string, any> = {}): Promise<CliResult> {
    try {
      if (kind === "command") return this.generateCommand(name, options)
      if (kind === "strategy") return this.generateStrategy(name, options)
      if (kind === "verifier") return this.generateVerifier(name, options)
      if (kind === "adapter") {
        return this.generatePersistence({...options, artifact: "adapter"})
      }
      const artifactMap: Record<string, EntityArtifact> = {
        schema: "schema",
        model: "model",
        entity: "entity",
        repository: "repository",
        migration: "migration",
        mapper: "mapper",
        factory: "factory",
      }
      const artifact = artifactMap[kind]
      if (artifact) {
        return this.generatePersistence({...options, entity: name, artifact})
      }
      const target = path.join(this.workdir, "source", "auth", "generated", `${name}.${kind}.ts`)
      if (fs.existsSync(target) && options.mode !== "force") {
        return result(EXIT.conflict, {error: true, file: path.relative(this.workdir, target)}, "Fichier existant.")
      }
      const content = [
        "/**",
        " * @raiton-auth-generated",
        ` * artifact: ${kind}`,
        ` * name: ${name}`,
        " */",
        "",
        `// Squelette ${kind} pour ${name}.`,
        "// Délègue à AuthRuntime.require() et ne duplique jamais l'authentification.",
        "",
        "// @raiton-auth-extension:start",
        "// @raiton-auth-extension:end",
      ].join("\n")
      if (!(options["dry-run"] || options.dryRun)) {
        fs.mkdirSync(path.dirname(target), {recursive: true})
        fs.writeFileSync(target, content, "utf-8")
      }
      return result(EXIT.success, {file: path.relative(this.workdir, target), dryRun: boolean(options["dry-run"] ?? options.dryRun)})
    } catch (error) {
      return errorResult(error)
    }
  }

  private generateCommand(name: string, options: Record<string, any>): CliResult {
    const target = path.join(this.workdir, ".raiton", "cli", "commands", `${name}.command.ts`)
    if (fs.existsSync(target) && options.mode !== "force") {
      return result(EXIT.conflict, {error: true, file: path.relative(this.workdir, target)}, "Commande existante.")
    }
    const className = `${name.split(/[^a-zA-Z0-9]/).filter(Boolean).map(part => part.charAt(0).toUpperCase() + part.slice(1)).join("")}Command`
    const content = [
      "import {RaitonCommand} from \"raiton/core\"",
      "",
      `export default class ${className} extends RaitonCommand {`,
      `  public readonly name = "${name}"`,
      `  public readonly description = "Commande ${name}"`,
      "  public readonly version = \"1.0.0\"",
      "",
      "  public register(): void {",
      "    this.cli.command(this.name)",
      "      .description(this.description)",
      "      .option(\"--json\", \"Sortie JSON\")",
      "      .action((options) => this.run(options))",
      "  }",
      "",
      "  protected async run(options: {json?: boolean}): Promise<void> {",
      "    const output = {command: this.name, workdir: this.workdir, ok: true}",
      "    if (options.json) process.stdout.write(JSON.stringify(output) + \"\\n\")",
      "    else process.stdout.write(`${this.name}: ok\\n`)",
      "  }",
      "}",
      "",
    ].join("\n")
    if (!(options["dry-run"] || options.dryRun)) {
      fs.mkdirSync(path.dirname(target), {recursive: true})
      fs.writeFileSync(target, content, "utf-8")
    }
    return result(EXIT.success, {file: path.relative(this.workdir, target)})
  }

  private generateStrategy(type: string, options: Record<string, any>): CliResult {
    const supported = ["jwt", "bearer", "local", "api-key", "oauth2", "oidc"]
    if (!supported.includes(type)) {
      return result(EXIT.usage, {error: true, supported}, `Type de stratégie inconnu: ${type}`)
    }
    const target = path.join(this.workdir, "source", "auth", "strategies", `${type}.strategy.ts`)
    const content = [
      "/**",
      " * @raiton-auth-generated",
      ` * artifact: strategy`,
      ` * type: ${type}`,
      " */",
      "import {createStrategy} from \"raiton/auth\"",
      "import type {AuthStrategyDefinition} from \"raiton/types\"",
      "",
      `export const ${type.replace(/[^a-zA-Z0-9]/g, "")}StrategyDefinition: AuthStrategyDefinition = {`,
      `  type: "${type}",`,
      "  verify: \"auth.jwt.verify\",",
      "  secretEnv: \"AUTH_ACCESS_TOKEN_SECRET\",",
      "}",
      "",
      "export const createRaitonStrategy = (name: string, definition = " + type.replace(/[^a-zA-Z0-9]/g, "") + "StrategyDefinition) =>",
      "  createStrategy(name, definition)",
      "",
      "// @raiton-auth-extension:start",
      "// @raiton-auth-extension:end",
    ].join("\n")
    if (!(options["dry-run"] || options.dryRun)) {
      fs.mkdirSync(path.dirname(target), {recursive: true})
      fs.writeFileSync(target, content, "utf-8")
    }
    return result(EXIT.success, {file: path.relative(this.workdir, target), config: `auth.strategies.${type}`})
  }

  private generateVerifier(type: string, _options: Record<string, any>): CliResult {
    const supported: Record<string, string> = {local: "auth.local.verify", jwt: "auth.jwt.verify", "api-key": "auth.apiKey.verify"}
    if (!supported[type]) return result(EXIT.usage, {error: true, supported: Object.keys(supported)})
    const target = path.join(this.workdir, "source", "auth", "verifiers", `${type}.verifier.ts`)
    const content = [
      "/**",
      " * @raiton-auth-generated",
      ` * artifact: verifier`,
      ` * strategy: ${type}`,
      " */",
      "import {AuthRuntime} from \"@raiton/auth\"",
      "import type {AuthVerifyCallable} from \"raiton/types\"",
      "",
      `export const verify: AuthVerifyCallable = async (payload, context) => {`,
      "  const auth = AuthRuntime.require()",
      `  const verifier = new (await import("@raiton/auth")).${type === "local" ? "LocalVerifier" : type === "jwt" ? "JwtVerifier" : "ApiKeyVerifier"}(auth)`,
      "  return verifier.verify(payload as any, context)",
      "}",
      "",
      "// @raiton-auth-extension:start",
      "// @raiton-auth-extension:end",
    ].join("\n")
    fs.mkdirSync(path.dirname(target), {recursive: true})
    fs.writeFileSync(target, content, "utf-8")
    return result(EXIT.success, {file: path.relative(this.workdir, target), token: supported[type]})
  }

  async doctor(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      const raiton = await raitonProjectConfig(this.workdir)
      const checks: Array<{name: string; status: "pass" | "warn" | "fail"; message?: string; remediation?: string}> = []
      const authEnabled = Boolean(raiton.auth?.enabled)
      const protectedCapability = config.capabilities.some(capability => capability !== "foundation")
      if (protectedCapability && !authEnabled) {
        checks.push({
          name: "auth.enabled",
          status: "fail",
          message: "Des capacités protégées sont actives mais auth.enabled est false.",
          remediation: "Ajoutez auth.enabled: true dans raiton.config.*.",
        })
      } else {
        checks.push({name: "auth.enabled", status: "pass"})
      }
      for (const name of [
        config.secrets.accessTokenEnv,
        ...(config.capabilities.includes("federation") ? [config.secrets.mfaPepperEnv] : []),
        ...(config.capabilities.includes("privacy") ? [config.secrets.exportSigningEnv] : []),
      ]) {
        checks.push(process.env[name]
          ? {name: `secret:${name}`, status: "pass"}
          : {name: `secret:${name}`, status: "fail", message: "Secret absent", remediation: `Définissez ${name}.`})
      }
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const supported = kernel.adapter.capabilities.map(capability => normalizeCapability(capability))
      for (const capability of config.capabilities) {
        if (capability === "foundation") continue
        checks.push(supported.includes(capability)
          ? {name: `capability:${capability}`, status: "pass"}
          : {
            name: `capability:${capability}`,
            status: "fail",
            message: "Capacité absente de l'adaptateur",
            remediation: "Régénérez ou complétez l'adaptateur.",
          })
      }
      const health = await authHealth(kernel)
      checks.push(...health.checks
        .filter(check => !check.name.startsWith("secret:"))
        .map(check => check.status === "warn" ? {...check, status: "warn" as const} : check))
      const {manifest, error} = readManifest(this.workdir, config.persistence.manifest ?? MANIFEST_FILE)
      if (error) checks.push({name: "manifest", status: "fail", message: error, remediation: "Régénérez la persistance."})
      else if (!manifest) checks.push({name: "manifest", status: "warn", message: "Aucun manifeste de persistance", remediation: "Exécutez generate persistence --all."})
      else {
        checks.push({name: "manifest", status: "pass", message: `${manifest.entities.length} entité(s)`})
        try {
          const generation = await this.generationOptions({all: true})
          const drift = checkAgainstManifest(this.workdir, buildPlan({...generation, mode: "check"}))
          const missing = drift.filter(file => file.status === "missing")
          const modified = drift.filter(file => file.status === "modified")
          if (missing.length) checks.push({name: "manifest:files", status: "fail", message: `${missing.length} fichier(s) manquant(s)`, remediation: "Exécutez generate persistence --mode patch."})
          else if (modified.length) checks.push({name: "manifest:files", status: "warn", message: `${modified.length} fichier(s) modifié(s) hors zone d'extension`, remediation: "Exécutez generate persistence --mode check."})
          else checks.push({name: "manifest:files", status: "pass"})
        } catch {
          checks.push({name: "manifest:files", status: "warn", message: "Vérification de dérive impossible"})
        }
      }
      if (raiton.orm && manifest) {
        const orm = typeof raiton.orm === "string" ? raiton.orm : raiton.orm?.type
        checks.push(orm === manifest.orm
          ? {name: "orm", status: "pass"}
          : {name: "orm", status: "fail", message: `ORM ${orm} ≠ manifeste ${manifest.orm}`, remediation: "Régénérez avec l'ORM déclaré."})
      }
      if (raiton.cqrs?.enabled) checks.push({name: "cqrs", status: "pass", message: "Bus CQRS activé"})
      if (raiton.bull?.enabled) checks.push({name: "queues", status: "pass", message: "Files activées"})
      else if (config.capabilities.includes("identity") || config.capabilities.includes("federation") || config.capabilities.includes("privacy")) {
        checks.push({name: "queues", status: "warn", message: "Files désactivées: fallback synchrone ou erreur explicite."})
      }
      if (raiton.graphql?.enabled) checks.push({name: "graphql", status: "pass", message: "GraphQL activé"})
      const gitignore = ensureGitignore(this.workdir)
      if (gitignore.changed) checks.push({name: "gitignore", status: "pass", message: gitignore.message})
      if (boolean(options.fix)) {
        // The only safe automatic fix is the .gitignore exception above.
      }
      const status = checks.some(check => check.status === "fail")
        ? "unhealthy"
        : checks.some(check => check.status === "warn")
          ? "degraded"
          : "healthy"
      const report = {
        status,
        capabilities: config.capabilities,
        adapter: kernel.adapter.name,
        orm: raiton.orm ?? null,
        checks,
      }
      return result(status === "unhealthy" ? EXIT.diagnostic : EXIT.success, report, status)
    } catch (error) {
      return errorResult(error)
    }
  }

  async migrate(action: string, options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      const {manifest} = readManifest(this.workdir, config.persistence.manifest ?? MANIFEST_FILE)
      if (!manifest) {
        return result(EXIT.prerequisite, {error: true, message: "Manifeste absent"}, "Générez la persistance avant de migrer.")
      }
      const migrations = manifest.entities.flatMap(entity =>
        entity.files.filter(file => file.path.includes("/migrations/")).map(file => ({entity: entity.name, path: file.path, hash: file.hash})),
      )
      const appliedFile = path.join(this.workdir, ".raiton", "auth-migrations.json")
      const applied: Record<string, string> = fs.existsSync(appliedFile) ? JSON.parse(fs.readFileSync(appliedFile, "utf-8")) : {}
      const pending = migrations.filter(migration => !applied[migration.path])
      if (action === "status") {
        return result(EXIT.success, {migrations, applied, pending})
      }
      if (action === "plan") {
        return result(EXIT.success, {plan: pending.map(item => ({...item, destructive: false, additive: true})), dryRun: boolean(options.dryRun)})
      }
      if (action === "apply") {
        if (boolean(options.dryRun)) return result(EXIT.success, {applied: [], pending, dryRun: true})
        if (!boolean(options.yes) && !boolean(options.force)) {
          return result(EXIT.refused, {error: true, pending}, "Confirmation requise pour appliquer les migrations.")
        }
        for (const migration of pending) applied[migration.path] = new Date().toISOString()
        fs.mkdirSync(path.dirname(appliedFile), {recursive: true})
        fs.writeFileSync(appliedFile, JSON.stringify(applied, null, 2) + "\n", "utf-8")
        return result(EXIT.success, {applied: pending, file: path.relative(this.workdir, appliedFile)})
      }
      return result(EXIT.usage, {error: true}, `Action migrate inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async seed(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      if (process.env.NODE_ENV === "production" && !boolean(options.yes) && !boolean(options.force)) {
        return result(EXIT.refused, {error: true}, "L'amorçage en production exige --yes.")
      }
      const kernel = await cliKernel(this.workdir, {validateSecrets: true})
      const adminEmail = options.admin ? String(options.admin) : undefined
      let admin: any = null
      let temporaryPassword: string | undefined
      if (adminEmail) {
        const existing = await kernel.adapter.users.findOne({email: adminEmail.toLowerCase()})
        if (existing) {
          admin = {user: kernel.identity.view(existing)}
        } else {
          const created = await kernel.identity.adminCreateUser({
            email: adminEmail,
            password: "",
            temporaryPassword: true,
            status: "active",
          }, {actorId: "cli"})
          admin = created
          temporaryPassword = created.temporaryPassword
        }
      }
      let organization: any = null
      if (kernel.config.capabilities.includes("organizations")) {
        organization = await kernel.organizations.ensureRoot(admin ? (admin.user?.id ?? admin.id) : "system", {actorId: "cli"})
        await kernel.accessControl.seedDefaultRoles(organization.id)
        if (admin) {
          const founder = await kernel.accessControl.founderRole(organization.id)
          if (founder) await kernel.accessControl.assignRole(admin.user?.id ?? admin.id, founder.id, organization.id, {actorId: "cli"})
        }
      } else if (kernel.config.capabilities.includes("access-control") && options.roles !== false) {
        await kernel.accessControl.seedDefaultRoles(null as any)
      }
      return result(EXIT.success, {
        organization,
        admin,
        temporaryPassword,
        warning: temporaryPassword ? "Le mot de passe temporaire ne sera plus affiché." : undefined,
      }, "Amorçage terminé.")
    } catch (error) {
      return errorResult(error)
    }
  }

  async user(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const ctx = {actorId: "cli"}
      if (action === "create") {
        const created = await kernel.identity.adminCreateUser({
          email: options.email,
          username: options.username,
          phone: options.phone,
          password: options.password ?? "",
          temporaryPassword: boolean(options["temporary-password"] ?? options.temporaryPassword, true),
          status: options.status ?? "active",
          tenantId: options.tenant ?? options.tenantId,
        }, ctx)
        return result(EXIT.success, created)
      }
      if (action === "list") {
        return result(EXIT.success, await kernel.identity.adminListUsers({
          search: options.search,
          status: options.status,
          tenantId: options.tenant ?? options.tenantId,
          limit: options.limit ? Number(options.limit) : undefined,
          offset: options.offset ? Number(options.offset) : undefined,
        }))
      }
      const id = args[0] ?? options.id
      if (!id) return result(EXIT.usage, {error: true}, "Identifiant utilisateur requis.")
      if (action === "show") return result(EXIT.success, await kernel.identity.getProfile(id))
      if (action === "update") {
        return result(EXIT.success, await kernel.identity.updateProfile(id, {
          email: options.email,
          username: options.username,
          phone: options.phone,
          profile: options.profile ? parseValue(options.profile) as any : undefined,
        }))
      }
      if (action === "disable") return result(EXIT.success, await kernel.identity.adminSetStatus(id, "inactive", ctx))
      if (action === "enable") return result(EXIT.success, await kernel.identity.adminSetStatus(id, "active", ctx))
      if (action === "delete") {
        if (!boolean(options.yes) && !boolean(options.force)) return result(EXIT.refused, {error: true}, "Confirmation requise.")
        await kernel.identity.adminDeleteUser(id, ctx)
        return result(EXIT.success, {success: true})
      }
      if (action === "reset-password") return result(EXIT.success, await kernel.identity.adminResetPassword(id, ctx))
      if (action === "revoke-sessions") {
        await kernel.identity.revokeAllSessions(id, undefined, ctx)
        return result(EXIT.success, {success: true})
      }
      return result(EXIT.usage, {error: true}, `Action user inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async org(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const ctx = {actorId: "cli"}
      if (action === "create") {
        return result(EXIT.success, await kernel.organizations.create("cli", {
          name: args[0] ?? options.name,
          description: options.description,
          code: options.code,
          country: options.country,
        }, ctx))
      }
      if (action === "list") {
        const userId = options.user
        if (userId) return result(EXIT.success, await kernel.organizations.listForUser(userId))
        return result(EXIT.success, await kernel.adapter.organizations.findMany())
      }
      const id = args[0] ?? options.id
      if (!id) return result(EXIT.usage, {error: true}, "Identifiant organisation requis.")
      if (action === "show") {
        const organization = await kernel.adapter.organizations.findById(id)
        return organization ? result(EXIT.success, organization) : result(EXIT.prerequisite, {error: true}, "Organisation introuvable.")
      }
      if (action === "update") {
        return result(EXIT.success, await kernel.organizations.update("cli", id, {
          name: options.name,
          description: options.description,
          code: options.code,
          country: options.country,
        }, ctx))
      }
      if (action === "delete") {
        if (!boolean(options.yes) && !boolean(options.force)) return result(EXIT.refused, {error: true}, "Confirmation requise.")
        await kernel.organizations.softDelete(options.owner ?? "cli", id, ctx)
        return result(EXIT.success, {success: true})
      }
      if (action === "add-member") {
        return result(EXIT.success, await kernel.organizations.addMember("cli", id, args[1] ?? options.user, options.role, ctx))
      }
      if (action === "remove-member") {
        await kernel.organizations.removeMember("cli", id, args[1] ?? options.user, ctx)
        return result(EXIT.success, {success: true})
      }
      if (action === "transfer-owner") {
        await kernel.organizations.transferOwnership("cli", id, options.user ?? args[1], ctx)
        return result(EXIT.success, {success: true})
      }
      return result(EXIT.usage, {error: true}, `Action org inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async role(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const organizationId = options.organization ?? options.org ?? args[0]
      if (!organizationId) return result(EXIT.usage, {error: true}, "Organisation requise (--organization).")
      const ctx = {actorId: "cli"}
      if (action === "list") return result(EXIT.success, await kernel.accessControl.listRoles(organizationId))
      const roleId = args[0] ?? options.id
      if (action === "show") {
        const roles = await kernel.accessControl.listRoles(organizationId)
        return result(EXIT.success, roles.find(role => role.id === roleId) ?? null)
      }
      if (action === "create") {
        return result(EXIT.success, await kernel.accessControl.createRole("cli", organizationId, {
          name: options.name ?? args[1],
          level: Number(options.level ?? 10),
          color: options.color,
          permissions: options.permissions ? parseValue(options.permissions) as any : [],
        }, ctx))
      }
      if (!roleId) return result(EXIT.usage, {error: true}, "Rôle requis.")
      if (action === "update") {
        return result(EXIT.success, await kernel.accessControl.updateRole("cli", organizationId, roleId, {
          name: options.name,
          level: options.level ? Number(options.level) : undefined,
          color: options.color,
          permissions: options.permissions ? parseValue(options.permissions) as any : undefined,
        }, ctx))
      }
      if (action === "delete") {
        await kernel.accessControl.deleteRole("cli", organizationId, roleId, ctx)
        return result(EXIT.success, {success: true})
      }
      if (action === "assign") {
        return result(EXIT.success, await kernel.accessControl.assignRole(options.user, roleId, organizationId, ctx))
      }
      if (action === "unassign") {
        await kernel.accessControl.revokeRole(options.user, roleId, organizationId, ctx)
        return result(EXIT.success, {success: true})
      }
      return result(EXIT.usage, {error: true}, `Action role inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async session(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      if (action === "list") {
        if (!options.user) return result(EXIT.usage, {error: true}, "--user requis.")
        return result(EXIT.success, await kernel.identity.listSessions(options.user))
      }
      if (action === "revoke") {
        if (!options.user || !args[0]) return result(EXIT.usage, {error: true}, "--user et session requis.")
        await kernel.identity.revokeSession(options.user, args[0], {actorId: "cli"})
        return result(EXIT.success, {success: true})
      }
      if (action === "revoke-all") {
        if (!options.user) return result(EXIT.usage, {error: true}, "--user requis.")
        await kernel.identity.revokeAllSessions(options.user, undefined, {actorId: "cli"})
        return result(EXIT.success, {success: true})
      }
      return result(EXIT.usage, {error: true}, `Action session inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async key(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const organizationId = options.organization ?? options.org
      if (!organizationId) return result(EXIT.usage, {error: true}, "--organization requis.")
      const ctx = {actorId: "cli"}
      if (action === "create") {
        return result(EXIT.success, await kernel.organizations.createApiKey("cli", organizationId, options.name ?? args[0] ?? "Clé CLI", {
          expiresAt: options.expires,
          type: options.type,
        }, ctx))
      }
      if (action === "list") return result(EXIT.success, await kernel.organizations.listApiKeys(organizationId))
      const id = args[0] ?? options.id
      if (action === "revoke") {
        await kernel.organizations.revokeApiKey("cli", organizationId, id, ctx)
        return result(EXIT.success, {success: true})
      }
      if (action === "rotate") {
        return result(EXIT.success, await kernel.organizations.rotateApiKey("cli", organizationId, id, ctx))
      }
      return result(EXIT.usage, {error: true}, `Action key inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async invitation(action: string, args: string[], options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await cliKernel(this.workdir, {validateSecrets: false})
      const organizationId = options.organization ?? options.org
      if (action === "create") {
        if (!organizationId || !options.target) return result(EXIT.usage, {error: true}, "--organization et --target requis.")
        const resultValue = await kernel.organizations.invite("cli", organizationId, options.target, options.role, {actorId: "cli"})
        return result(EXIT.success, {
          invitationId: resultValue.invitation.id,
          expiresAt: resultValue.invitation.expiresAt,
          token: resultValue.token,
          warning: "Le jeton d'invitation ne sera plus affiché.",
        })
      }
      if (action === "list") {
        if (!organizationId) return result(EXIT.usage, {error: true}, "--organization requis.")
        return result(EXIT.success, await kernel.organizations.listInvitations(organizationId))
      }
      if (action === "revoke") {
        if (!organizationId || !args[0]) return result(EXIT.usage, {error: true}, "--organization et invitation requis.")
        await kernel.organizations.revokeInvitation("cli", organizationId, args[0], {actorId: "cli"})
        return result(EXIT.success, {success: true})
      }
      if (action === "accept") {
        if (!options.user || !args[0]) return result(EXIT.usage, {error: true}, "--user et jeton requis.")
        return result(EXIT.success, await kernel.organizations.acceptInvitation(options.user, args[0], {actorId: "cli"}))
      }
      return result(EXIT.usage, {error: true}, `Action invitation inconnue: ${action}`)
    } catch (error) {
      return errorResult(error)
    }
  }

  async openapi(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      const paths = openApiPaths(config.capabilities)
      const document = {
        openapi: "3.1.0",
        info: {
          title: "Raiton Auth",
          version: "0.1.0",
          description: `Capacités actives: ${config.capabilities.join(", ")}`,
        },
        paths,
        components: {
          securitySchemes: {
            bearerAuth: {type: "http", scheme: "bearer", bearerFormat: "JWT"},
            apiKey: {type: "apiKey", in: "header", name: "x-api-key"},
          },
        },
      }
      const output = options.output ?? options.o
      if (output) {
        const target = path.isAbsolute(output) ? output : path.join(this.workdir, output)
        if (!(options["dry-run"] || options.dryRun)) {
          fs.mkdirSync(path.dirname(target), {recursive: true})
          fs.writeFileSync(target, JSON.stringify(document, null, 2) + "\n", "utf-8")
        }
        return result(EXIT.success, {file: path.relative(this.workdir, target), paths: Object.keys(paths).length})
      }
      return result(EXIT.success, document)
    } catch (error) {
      return errorResult(error)
    }
  }

  async upgrade(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const packageJson = JSON.parse(fs.readFileSync(path.join(this.workdir, "package.json"), "utf-8"))
      const installed = packageJson.dependencies?.["@raiton/auth"] ?? packageJson.devDependencies?.["@raiton/auth"] ?? "workspace"
      const target = options.to ?? "0.1.0"
      return result(EXIT.success, {
        installed,
        target,
        breaking: [],
        steps: installed === target ? [] : ["npm install @raiton/auth@latest", "bun raiton auth doctor", "bun raiton auth generate persistence --mode check"],
        dryRun: boolean(options.dryRun),
      })
    } catch (error) {
      return errorResult(error)
    }
  }
}

function openApiPaths(capabilities: string[]): Record<string, any> {
  const paths: Record<string, any> = {}
  const add = (path: string, method: string, tag: string, security = true) => {
    paths[path] = paths[path] ?? {}
    paths[path][method] = {
      tags: [tag],
      ...(security ? {security: [{bearerAuth: []}]} : {}),
      responses: {
        "200": {description: "Succès"},
        "401": {description: "Non authentifié"},
        "403": {description: "Refusé"},
      },
    }
  }
  if (capabilities.includes("identity")) {
    add("/auth/sign-up", "post", "Identity", false)
    add("/auth/sign-in", "post", "Identity", false)
    add("/auth/refresh", "post", "Identity", false)
    add("/auth/logout", "post", "Identity")
    add("/auth/me", "get", "Identity")
    add("/auth/sessions", "get", "Identity")
  }
  if (capabilities.includes("organizations")) {
    add("/organizations", "get", "Organizations")
    add("/organizations/current", "get", "Organizations")
    add("/organizations/current/members", "get", "Organizations")
    add("/organizations/current/api-keys", "get", "Organizations")
  }
  if (capabilities.includes("access-control")) {
    add("/access-control/roles", "get", "Access Control")
    add("/access-control/me/permissions", "get", "Access Control")
  }
  if (capabilities.includes("preferences")) {
    add("/user-preferences", "get", "Preferences")
    add("/settings", "get", "Settings")
  }
  if (capabilities.includes("federation")) {
    add("/auth/otp/request", "post", "Federation", false)
    add("/auth/mfa/methods", "get", "Federation")
    add("/oauth/token", "post", "OAuth", false)
    add("/.well-known/openid-configuration", "get", "OAuth", false)
  }
  if (capabilities.includes("privacy")) {
    add("/privacy/documents", "get", "Privacy", false)
    add("/privacy/consents", "get", "Privacy")
    add("/privacy/requests/export", "post", "Privacy")
    add("/audit/events", "get", "Audit")
  }
  return paths
}
