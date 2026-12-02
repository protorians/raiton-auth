import "reflect-metadata"
import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {Plugin} from "raiton/framework"
import {Application, AuthManager, RaitonConfig} from "raiton/core"
import type {PluginScope} from "raiton/core"
import type {AuthAdapter, AuthModuleConfigInput} from "./types.ts"
import {MemoryAuthAdapter} from "./adapters/memory.ts"
import {AuthRuntime, type AuthKernel} from "./kernel.ts"
import {loadProjectConfig, normalizeCapability, resolveAuthConfig, validateCapabilityComposition, validateSecrets} from "./config.ts"
import {registerAuthVerifiers, DurableSessionStore, DEFAULT_VERIFIER_TOKENS} from "./verifiers.ts"
import {AuthError, AUTH_ERRORS} from "./errors.ts"
import {AUTH_EVENTS} from "./events.ts"

let providedAdapter: AuthAdapter | (() => AuthAdapter) | null = null
let lastKernel: AuthKernel | null = null
let durableSessionStore: DurableSessionStore | null = null

export function setAuthAdapter(adapter: AuthAdapter | (() => AuthAdapter) | null): void {
  providedAdapter = adapter
}

export function getAuthAdapter(): AuthAdapter {
  if (!providedAdapter) return new MemoryAuthAdapter()
  return typeof providedAdapter === "function" ? providedAdapter() : providedAdapter
}

export function getDurableSessionStore(): DurableSessionStore | null {
  return durableSessionStore
}

export function getAuthKernel(): AuthKernel | null {
  return lastKernel
}

async function moduleConfig(project: Record<string, any>): Promise<AuthModuleConfigInput> {
  const auth = project.auth ?? {}
  const nested = auth.module ?? project.authModule ?? {}
  const adapter = auth.adapter
  if (adapter && typeof adapter === "object" && typeof adapter.transaction === "function") {
    providedAdapter = adapter as AuthAdapter
  }
  const fileConfig = await loadProjectConfig(process.cwd())
  return {...fileConfig, ...nested} as AuthModuleConfigInput
}

async function generatedAdapter(config: ReturnType<typeof resolveAuthConfig>, project: Record<string, any>): Promise<AuthAdapter | undefined> {
  if (providedAdapter) return undefined
  const orm = config.persistence.orm
  if (!orm) return undefined
  const candidates = [
    path.join("source", "auth", "persistence", orm, "adapter.ts"),
    path.join(config.persistence.directory ?? "source/database", "auth", "persistence", orm, "adapter.ts"),
    path.join("source", "auth", "persistence", "adapter.ts"),
  ]
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue
    try {
      const module = await import(pathToFileURL(path.resolve(candidate)).href)
      const factoryName = Object.keys(module).find(key => /^create.*AuthAdapter$/.test(key))
      const token = (typeof project.orm === "string" ? project.orm : project.orm?.token) ?? orm
      const provider = Application.container.get(token) as any
      const db = provider?.db ?? provider?.client ?? provider?.connection ?? provider
      if (module.default && typeof module.default.transaction === "function") return module.default as AuthAdapter
      if (factoryName && typeof module[factoryName] === "function") {
        if (!db) {
          throw new Error(`Le provider ORM "${token}" est introuvable dans le conteneur.`)
        }
        const adapter = module[factoryName](db)
        if (adapter && typeof adapter.transaction === "function") return adapter as AuthAdapter
      }
      throw new Error(`Le fichier ${candidate} n'expose pas de fabrique d'adaptateur.`)
    } catch (error: any) {
      throw new AuthError(AUTH_ERRORS.ADAPTER_INCOMPLETE, {
        file: candidate,
        message: error?.message ?? String(error),
        hint: "Générez le kit ORM Raiton et vérifiez le token du provider.",
      })
    }
  }
  return undefined
}

/**
 * Idempotent module plugin. It mounts no parallel router and no second auth
 * engine: it configures the kernel, exposes Raiton verifiers, subscribes to the
 * framework's authentication decisions and publishes lifecycle events.
 */
@Plugin({name: "raiton-auth"})
export class AuthPlugin {
  async setup(scope: PluginScope): Promise<void> {
    const project = RaitonConfig.toObject() as Record<string, any>
    const input = await moduleConfig(project)
    const config = resolveAuthConfig(input)
    const authEnabled = Boolean(project.auth?.enabled)
    validateCapabilityComposition(config, authEnabled)
    if (authEnabled) validateSecrets(config)

    const configuredAdapter = await generatedAdapter(config, project)
    if (!configuredAdapter && config.persistence.orm && process.env.NODE_ENV === "production") {
      throw new AuthError(AUTH_ERRORS.ADAPTER_MISSING, {
        orm: config.persistence.orm,
        hint: "Générez l'adaptateur ou fournissez-le via auth.adapter / setAuthAdapter().",
      })
    }
    const adapter = configuredAdapter ?? getAuthAdapter()
    const kernel = AuthRuntime.configure(config, {adapter, validateSecrets: authEnabled})
    lastKernel = kernel
    await kernel.seedDefaults()

    if (authEnabled) {
      registerAuthVerifiers(kernel)
      if (project.auth?.session?.enabled && project.auth.session.store === "raiton-auth") {
        durableSessionStore = new DurableSessionStore()
        kernel.identity.browserSessionStore = durableSessionStore
        const manager = AuthManager.current
        await manager.configureFromProject()
        manager.attachSessions(durableSessionStore as any)
      }
      const unsubscribe = AuthManager.current.onEvent((event) => {
        void kernel.privacy.recordAuthDecision(event as any, {
          requestId: event.requestId,
        }).catch(() => undefined)
      })
      scope.addHook("onStop", () => {
        unsubscribe()
      })
    }

    scope.addHook("onStart", async () => {
      await kernel.deps.events.publish(AUTH_EVENTS.AuthStarted, {
        capabilities: config.capabilities,
        adapter: kernel.adapter.name,
      }, {})
    })

    // Expose the health report for the application and the CLI.
    if (typeof (scope as any).use === "function") {
      ;(scope as any).use(async ({context, next}: any) => {
        context.state.authModule = {
          name: "@raiton/auth",
          capabilities: config.capabilities,
          adapter: kernel.adapter.name,
        }
        return next()
      })
    }
  }
}

export interface AuthHealthReport {
  status: "healthy" | "degraded" | "unhealthy"
  adapter: string
  capabilities: string[]
  checks: Array<{name: string; status: "pass" | "warn" | "fail"; message?: string; remediation?: string}>
}

export async function authHealth(kernel: AuthKernel | null = AuthRuntime.current): Promise<AuthHealthReport> {
  const checks: AuthHealthReport["checks"] = []
  if (!kernel) {
    return {
      status: "unhealthy",
      adapter: "none",
      capabilities: [],
      checks: [{name: "kernel", status: "fail", message: "Kernel non configuré", remediation: "Montez AuthPlugin."}],
    }
  }
  const supported = kernel.adapter.capabilities.map(capability => normalizeCapability(capability))
  for (const capability of kernel.config.capabilities) {
    if (capability === "foundation") continue
    if (!supported.includes(capability)) {
      checks.push({
        name: `capability:${capability}`,
        status: "fail",
        message: "Capacité non prise en charge par l'adaptateur",
        remediation: "Régénérez l'adaptateur pour cette capacité.",
      })
    }
  }
  const secretNames = [
    kernel.config.secrets.accessTokenEnv,
    ...(kernel.config.capabilities.includes("federation") ? [kernel.config.secrets.mfaPepperEnv] : []),
    ...(kernel.config.capabilities.includes("privacy") ? [kernel.config.secrets.exportSigningEnv] : []),
  ]
  for (const name of secretNames) {
    checks.push(!process.env[name]
      ? {
        name: `secret:${name}`,
        status: "fail",
        message: "Secret absent",
        remediation: `Définissez ${name}.`,
      }
      : {name: `secret:${name}`, status: "pass"})
  }
  const sessionCount = await kernel.adapter.sessions.count()
  const pendingDeletions = await kernel.adapter.privacyRequests.count({type: "deletion", status: "pending"})
  if (pendingDeletions > 0) {
    checks.push({
      name: "privacy:deletions",
      status: "warn",
      message: `${pendingDeletions} suppression(s) en attente`,
      remediation: "Exécutez la tâche de purge planifiée.",
    })
  }
  if (sessionCount > 0) {
    checks.push({name: "sessions", status: "pass", message: `${sessionCount} session(s) durable(s)`})
  }
  const status = checks.some(check => check.status === "fail")
    ? "unhealthy"
    : checks.some(check => check.status === "warn")
      ? "degraded"
      : "healthy"
  return {status, adapter: kernel.adapter.name, capabilities: kernel.config.capabilities, checks}
}

export {DEFAULT_VERIFIER_TOKENS}
