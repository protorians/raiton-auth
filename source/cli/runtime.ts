import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {RaitonConfig} from "raiton/core"
import type {AuthAdapter, AuthModuleConfig, AuthModuleConfigInput} from "../types.ts"
import {DEFAULT_AUTH_CONFIG, resolveAuthConfig} from "../config.ts"
import {MemoryAuthAdapter} from "../adapters/memory.ts"
import {AuthRuntime, createAuthKernel, type AuthKernel} from "../kernel.ts"

export const MODULE_CONFIG_STEMS = ["raiton-auth.config.json", "raiton-auth.config.mjs", "raiton-auth.config.js"]

export function configPath(workdir: string): string | null {
  for (const stem of MODULE_CONFIG_STEMS) {
    const target = path.join(workdir, stem)
    if (fs.existsSync(target)) return target
  }
  return null
}

export async function loadModuleConfig(workdir: string): Promise<AuthModuleConfigInput | null> {
  const file = configPath(workdir)
  if (!file) return null
  if (file.endsWith(".json")) {
    return JSON.parse(fs.readFileSync(file, "utf-8")) as AuthModuleConfigInput
  }
  const module = await import(pathToFileURL(file).href)
  const value = module?.default ?? module
  return value && typeof value === "object" ? value as AuthModuleConfigInput : null
}

export async function loadResolvedConfig(workdir: string): Promise<AuthModuleConfig> {
  return resolveAuthConfig(await loadModuleConfig(workdir) ?? {})
}

export function writeModuleConfig(workdir: string, config: AuthModuleConfigInput, force = false): string {
  const existing = configPath(workdir)
  if (existing && !force) {
    throw Object.assign(new Error(`Configuration existante: ${path.relative(workdir, existing)}`), {code: "AUTH_GENERATION_CONFLICT"})
  }
  const target = path.join(workdir, "raiton-auth.config.json")
  fs.writeFileSync(target, JSON.stringify(config, null, 2) + "\n", "utf-8")
  return target
}

export async function raitonProjectConfig(workdir: string): Promise<Record<string, any>> {
  await RaitonConfig.sync(workdir, {force: true})
  return RaitonConfig.toObject() as Record<string, any>
}

export async function loadAdapter(workdir: string, config: AuthModuleConfig, explicit?: string): Promise<AuthAdapter> {
  const candidates = [
    explicit,
    config.persistence?.directory ? path.join(config.persistence.directory, "auth", "persistence", `${config.persistence.orm}`, "adapter.ts") : undefined,
    "source/auth/persistence/adapter.ts",
    "source/database/auth/adapter.ts",
  ].filter((value): value is string => Boolean(value))
  for (const candidate of candidates) {
    const absolute = path.isAbsolute(candidate) ? candidate : path.join(workdir, candidate)
    if (!fs.existsSync(absolute)) continue
    try {
      const module = await import(pathToFileURL(absolute).href)
      const factory = module?.createAdapter ?? module?.default ?? module?.adapter
      const adapter = typeof factory === "function" ? await factory() : factory
      if (adapter && typeof adapter.transaction === "function") return adapter as AuthAdapter
    } catch {
      // A generated adapter may require the ORM runtime; fall back explicitly.
    }
  }
  return new MemoryAuthAdapter()
}

export async function cliKernel(workdir: string, options: {adapter?: string; validateSecrets?: boolean} = {}): Promise<AuthKernel> {
  const config = await loadResolvedConfig(workdir)
  const adapter = await loadAdapter(workdir, config, options.adapter)
  const kernel = createAuthKernel(config, {adapter, validateSecrets: options.validateSecrets ?? false})
  AuthRuntime.use(kernel)
  await kernel.seedDefaults()
  return kernel
}

export function projectExists(workdir: string): boolean {
  return fs.existsSync(path.join(workdir, "package.json"))
}

export function setDotPath(target: Record<string, any>, key: string, value: unknown): void {
  const parts = key.split(".")
  let current = target
  for (const part of parts.slice(0, -1)) {
    if (!current[part] || typeof current[part] !== "object") current[part] = {}
    current = current[part]
  }
  current[parts[parts.length - 1]] = value
}

export function parseValue(value: string): unknown {
  const trimmed = value.trim()
  if (trimmed === "true") return true
  if (trimmed === "false") return false
  if (trimmed === "null") return null
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed)
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      return JSON.parse(trimmed)
    } catch {
      return value
    }
  }
  return value
}

export function readRaitonJsonConfig(workdir: string): {file: string; config: Record<string, any>} | null {
  const candidates = ["raiton.config.json"]
  for (const stem of candidates) {
    const file = path.join(workdir, stem)
    if (!fs.existsSync(file)) continue
    return {file, config: JSON.parse(fs.readFileSync(file, "utf-8"))}
  }
  return null
}

export function writeRaitonJsonConfig(file: string, config: Record<string, any>): void {
  fs.writeFileSync(file, JSON.stringify(config, null, 2) + "\n", "utf-8")
}

export function ensureGitignore(workdir: string): {changed: boolean; message?: string} {
  const file = path.join(workdir, ".gitignore")
  if (!fs.existsSync(file)) return {changed: false}
  const content = fs.readFileSync(file, "utf-8")
  if (content.includes("!.raiton/cli/")) return {changed: false}
  if (!content.includes(".raiton")) return {changed: false}
  const updated = `${content.trimEnd()}\n!.raiton/cli/\n`
  fs.writeFileSync(file, updated, "utf-8")
  return {changed: true, message: "Exception !.raiton/cli/ ajoutée."}
}

export function defaultConfigInput(): AuthModuleConfigInput {
  return {
    ...DEFAULT_AUTH_CONFIG,
    secrets: {...DEFAULT_AUTH_CONFIG.secrets},
    capabilities: [...DEFAULT_AUTH_CONFIG.capabilities],
  } as AuthModuleConfigInput
}
