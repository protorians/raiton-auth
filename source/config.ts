import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {
  CAPABILITIES,
  CAPABILITY_BY_CODE,
  CAPABILITY_DEFINITIONS,
  type AuthModuleConfig,
  type AuthModuleConfigInput,
  type CapabilityCode,
  type CapabilityId,
  type CapabilityInput,
} from "./types.ts"
import {AUTH_ERRORS, AuthError} from "./errors.ts"

const DEPENDENCIES: Record<CapabilityId, CapabilityId[]> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, [...definition.requires]]),
) as Record<CapabilityId, CapabilityId[]>

const CAPABILITY_ALIASES: Record<string, CapabilityId> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.flatMap(definition => [
    [definition.id, definition.id],
    ...definition.aliases.map(alias => [alias, definition.id]),
  ]),
) as Record<string, CapabilityId>

export const DEFAULT_AUTH_CONFIG: AuthModuleConfig = {
  mode: "single",
  capabilities: ["foundation", "identity"],
  isolation: "row",
  password: {
    minLength: 8,
    maxLength: 256,
    requireUppercase: false,
    requireLowercase: true,
    requireNumber: true,
    requireSymbol: false,
    algorithm: "argon2id",
  },
  session: {
    accessTokenSeconds: 60 * 60 * 24 * 7,
    refreshTokenSeconds: 60 * 60 * 24 * 29,
    sessionSeconds: 60 * 60 * 24 * 29,
    deviceBinding: "soft",
    maxSessionsPerUser: 50,
    rotateRefreshTokens: true,
  },
  lockout: {
    maxAttempts: 5,
    windowSeconds: 60 * 15,
    lockSeconds: 60 * 15,
  },
  tenant: {
    defaultOrganizationName: "Espace principal",
    allowGroupAccess: false,
    requireOrganization: false,
    rootOnlyCapabilities: [],
  },
  notifications: {
    queue: "auth-notifications",
    fallback: "sync",
    securityTypes: [
      "password.changed",
      "pin.changed",
      "device.new",
      "account.locked",
      "api-key.created",
      "api-key.revoked",
      "organization.changed",
      "consent.accepted",
      "consent.revoked",
      "export.ready",
      "deletion.scheduled",
      "deletion.executed",
    ],
  },
  persistence: {
    orm: undefined,
    dialect: "postgres",
    directory: "source/database",
    tablePrefix: "auth_",
    strategy: "row",
    manifest: "raiton-auth.persistence.json",
  },
  secrets: {
    accessTokenEnv: "AUTH_ACCESS_TOKEN_SECRET",
    mfaPepperEnv: "AUTH_MFA_PEPPER",
    exportSigningEnv: "AUTH_EXPORT_SECRET",
    encryptionKeyEnv: "AUTH_ENCRYPTION_KEY",
  },
  identifiers: ["email"],
  businessIds: false,
  otp: {
    length: 6,
    ttlSeconds: 300,
    maxAttempts: 5,
    resendWindowSeconds: 60,
    provider: undefined,
  },
  mfa: {
    enabled: true,
    totpWindow: 1,
    recoveryCodeCount: 10,
    challengeSeconds: 900,
    webauthn: {
      rpName: "Raiton Auth",
      rpId: undefined,
      origins: [],
      requireHttps: true,
    },
  },
  oauth: {
    enabled: false,
    issuer: "https://auth.local",
    accessTokenSeconds: 3600,
    refreshTokenSeconds: 60 * 60 * 24 * 30,
    authorizationCodeSeconds: 300,
    defaultScopes: ["openid", "profile", "email"],
  },
  privacy: {
    graceDays: 30,
    exportTtlSeconds: 60 * 60,
    retention: [
      {category: "audit", days: 365},
      {category: "activity", days: 180},
      {category: "session", days: 29},
      {category: "security-event", days: 365},
    ],
  },
  observability: {
    logLevel: "info",
  },
}

function mergeDefined<T extends Record<string, any>>(base: T, patch?: Partial<T>): T {
  if (!patch) return {...base}
  const result: any = {...base}
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue
    if (value && typeof value === "object" && !Array.isArray(value)
      && base[key] && typeof base[key] === "object" && !Array.isArray(base[key])) {
      result[key] = mergeDefined(base[key], value as any)
    } else {
      result[key] = value
    }
  }
  return result
}

/**
 * Normalize any accepted capability spelling to its canonical name.
 * Accepted: canonical name, legacy numeric code (001–007), documented aliases.
 */
export function normalizeCapability(value: CapabilityInput): CapabilityId {
  const raw = String(value).trim().toLowerCase().replace(/[\s_]+/g, "-")
  const canonical = CAPABILITY_ALIASES[raw]
  if (canonical) return canonical
  const padded = /^[0-9]$/.test(raw) ? raw.padStart(3, "0") : raw
  const legacy = CAPABILITY_BY_CODE[padded as CapabilityCode]
  if (legacy) return legacy
  throw new AuthError(AUTH_ERRORS.CAPABILITY_UNKNOWN, {
    capability: value,
    available: CAPABILITIES,
    hint: `Utilisez un nom canonique: ${CAPABILITIES.join(", ")}.`,
  })
}

export function capabilityCode(capability: CapabilityInput): CapabilityCode {
  return CAPABILITY_DEFINITIONS.find(definition => definition.id === normalizeCapability(capability))!.code
}

export function capabilityLabel(capability: CapabilityInput): string {
  return CAPABILITY_DEFINITIONS.find(definition => definition.id === normalizeCapability(capability))!.label
}

export function capabilityAliases(capability: CapabilityInput): string[] {
  const id = normalizeCapability(capability)
  return [id, CAPABILITY_DEFINITIONS.find(definition => definition.id === id)!.code]
}

/**
 * Resolve a capability list to canonical names in declaration order.
 * `foundation` is always included; missing dependencies are a configuration
 * error, never silently inferred.
 */
export function resolveCapabilities(input?: CapabilityInput[] | string): CapabilityId[] {
  const values = Array.isArray(input)
    ? input
    : typeof input === "string"
      ? input.split(",")
      : []
  const selected = new Set<CapabilityId>(["foundation"])
  for (const value of values) {
    if (value === undefined || value === null || String(value).trim() === "") continue
    selected.add(normalizeCapability(value))
  }
  for (const capability of selected) {
    for (const dependency of DEPENDENCIES[capability]) {
      if (!selected.has(dependency)) {
        throw new AuthError(AUTH_ERRORS.CAPABILITY_DEPENDENCY, {
          capability,
          missing: dependency,
          label: CAPABILITY_DEFINITIONS.find(definition => definition.id === capability)?.label,
          hint: `Ajoutez la capacité « ${dependency} » à capabilities.`,
        })
      }
    }
  }
  return CAPABILITIES.filter(capability => selected.has(capability))
}

export const PROJECT_CONFIG_STEMS = [
  "raiton-auth.config.json",
  "raiton-auth.config.mjs",
  "raiton-auth.config.js",
  "raiton-auth.config.ts",
]

/** Locate the versionable module configuration without requiring the CLI. */
export function findProjectConfig(workdir = process.cwd()): string | null {
  for (const stem of PROJECT_CONFIG_STEMS) {
    const file = path.join(workdir, stem)
    if (fs.existsSync(file)) return file
  }
  return null
}

export async function loadProjectConfig(workdir = process.cwd()): Promise<AuthModuleConfigInput> {
  const file = findProjectConfig(workdir)
  if (!file) return {}
  try {
    if (file.endsWith(".json")) {
      return JSON.parse(fs.readFileSync(file, "utf-8")) as AuthModuleConfigInput
    }
    const module = await import(pathToFileURL(file).href)
    const value = module?.default ?? module
    return value && typeof value === "object" ? value as AuthModuleConfigInput : {}
  } catch (error: any) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
      file,
      message: error?.message ?? String(error),
      hint: "Corrigez raiton-auth.config.* avant de démarrer l'application.",
    })
  }
}

export function resolveAuthConfig(input: AuthModuleConfigInput = {}): AuthModuleConfig {
  const mode = input.mode ?? DEFAULT_AUTH_CONFIG.mode
  if (!["single", "multi", "hybrid"].includes(mode)) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "mode", value: mode})
  }
  const isolation = input.isolation ?? DEFAULT_AUTH_CONFIG.isolation
  if (!["row", "schema", "database"].includes(isolation)) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "isolation", value: isolation})
  }

  const config: AuthModuleConfig = mergeDefined(DEFAULT_AUTH_CONFIG, input as any)
  config.mode = mode
  config.isolation = isolation
  config.capabilities = resolveCapabilities(input.capabilities ?? DEFAULT_AUTH_CONFIG.capabilities)
  config.persistence = {...config.persistence, strategy: config.persistence.strategy ?? isolation}

  if (config.password.minLength < 8) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
      field: "password.minLength",
      hint: "The minimum password length cannot be lower than 8.",
    })
  }
  if (config.password.maxLength !== undefined && config.password.maxLength < config.password.minLength) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "password.maxLength"})
  }
  if (config.session.refreshTokenSeconds < config.session.accessTokenSeconds) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
      field: "session.refreshTokenSeconds",
      hint: "Refresh tokens must live at least as long as access tokens.",
    })
  }
  if (config.otp.length < 4 || config.otp.length > 10) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {field: "otp.length"})
  }
  if (config.mfa.webauthn.requireHttps
    && config.mfa.webauthn.origins.some(origin => origin.startsWith("http://") && !origin.includes("localhost"))) {
    throw new AuthError(AUTH_ERRORS.CONFIG_INVALID, {
      field: "mfa.webauthn.origins",
      hint: "WebAuthn origins must use HTTPS outside localhost.",
    })
  }
  if (config.mode === "multi") config.tenant.requireOrganization = true
  return config
}

export function hasCapability(config: AuthModuleConfig, capability: CapabilityInput): boolean {
  return config.capabilities.includes(normalizeCapability(capability))
}

export function capabilityRequiresAuth(config: AuthModuleConfig): boolean {
  return config.capabilities.some(capability => capability !== "foundation")
}

export function requireSecret(envName: string, field: string): string {
  const value = process.env[envName]
  if (!value || !value.trim()) {
    throw new AuthError(AUTH_ERRORS.SECRET_MISSING, {
      field,
      env: envName,
      hint: `Define ${envName} in the environment before starting the application.`,
    })
  }
  return value
}

export function validateSecrets(config: AuthModuleConfig): void {
  requireSecret(config.secrets.accessTokenEnv, "secrets.accessTokenEnv")
  if (hasCapability(config, "federation")) {
    requireSecret(config.secrets.mfaPepperEnv, "secrets.mfaPepperEnv")
  }
  if (hasCapability(config, "privacy")) {
    requireSecret(config.secrets.exportSigningEnv, "secrets.exportSigningEnv")
  }
}

export function validateCapabilityComposition(config: AuthModuleConfig, authEnabled: boolean): void {
  if (capabilityRequiresAuth(config) && !authEnabled) {
    throw new AuthError(AUTH_ERRORS.AUTH_REQUIRED, {
      field: "auth.enabled",
      capabilities: config.capabilities,
      hint: "Enable auth.enabled in raiton.config.* or disable the protected capabilities.",
    })
  }
}

export function validatePassword(password: string, config: AuthModuleConfig): void {
  const issues: string[] = []
  if (password.length < config.password.minLength) issues.push(`minimum ${config.password.minLength} caractères`)
  if (config.password.maxLength !== undefined && password.length > config.password.maxLength) {
    issues.push(`maximum ${config.password.maxLength} caractères`)
  }
  if (config.password.requireUppercase && !/[A-Z]/.test(password)) issues.push("une majuscule")
  if (config.password.requireLowercase && !/[a-z]/.test(password)) issues.push("une minuscule")
  if (config.password.requireNumber && !/[0-9]/.test(password)) issues.push("un chiffre")
  if (config.password.requireSymbol && !/[^A-Za-z0-9]/.test(password)) issues.push("un symbole")
  if (issues.length) {
    throw new AuthError(AUTH_ERRORS.PASSWORD_WEAK, {issues})
  }
}
