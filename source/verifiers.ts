import {Application} from "raiton/core"
import type {
  AuthSessionInterface,
  AuthSessionStoreInterface,
  AuthStrategyResult,
  AuthVerifyCallable,
} from "raiton/types"
import type {AuthKernel} from "./kernel.ts"
import {isAuthError} from "./errors.ts"
import type {RequestContext} from "./services/identity.ts"

export function contextFromRaiton(context: any): RequestContext {
  const headers = context?.req?.headers
  const header = (name: string): string | undefined => {
    if (!headers) return undefined
    if (typeof headers.get === "function") return headers.get(name) ?? undefined
    return headers[name] ?? undefined
  }
  return {
    ip: context?.req?.ip ?? header("x-forwarded-for") ?? undefined,
    deviceId: header("x-device-id"),
    userAgent: header("user-agent"),
    requestId: context?.state?.requestId,
    correlationId: context?.state?.requestId,
  }
}

function failure(error: unknown): AuthStrategyResult {
  if (isAuthError(error)) {
    const reason = error.code === "AUTH_SESSION_EXPIRED"
      ? "expired"
      : error.code === "AUTH_ACCOUNT_LOCKED" || error.code === "AUTH_ACCOUNT_DISABLED" || error.code === "AUTH_ACCOUNT_DELETED"
        ? "insufficient"
        : error.code === "AUTH_SECRET_MISSING" || error.code === "AUTH_ADAPTER_MISSING"
          ? "error"
          : "invalid"
    return {
      success: false,
      reason,
      message: error.message,
      error,
    }
  }
  return {success: false, reason: "error", error}
}

export class LocalVerifier {
  constructor(private readonly kernel: AuthKernel) {}

  async verify(payload: {username?: string; email?: string; identifier?: string; password: string}, context?: any): Promise<AuthStrategyResult> {
    try {
      const principal = await this.kernel.identity.verifyLocal(payload, contextFromRaiton(context))
      return {success: true, principal}
    } catch (error) {
      return failure(error)
    }
  }
}

export class JwtVerifier {
  constructor(private readonly kernel: AuthKernel) {}

  async verify(token: string, context?: any): Promise<AuthStrategyResult> {
    try {
      const principal = await this.kernel.identity.verifyAccessToken(String(token), contextFromRaiton(context))
      return {success: true, principal}
    } catch (error) {
      return failure(error)
    }
  }
}

export class ApiKeyVerifier {
  constructor(private readonly kernel: AuthKernel) {}

  async verify(token: string, context?: any): Promise<AuthStrategyResult> {
    try {
      const principal = await this.kernel.identity.verifyApiKey(String(token), contextFromRaiton(context))
      return {success: true, principal}
    } catch (error) {
      return failure(error)
    }
  }
}

export interface AuthVerifierTokens {
  local: string
  jwt: string
  apiKey: string
}

export const DEFAULT_VERIFIER_TOKENS: AuthVerifierTokens = {
  local: "auth.local.verify",
  jwt: "auth.jwt.verify",
  apiKey: "auth.apiKey.verify",
}

/**
 * Register the verifiers consumed by Raiton's `local`, `jwt` and `api-key`
 * strategies. No second authentication engine is created: Raiton still owns
 * extraction, ordering and the 401 challenge.
 */
export function registerAuthVerifiers(kernel: AuthKernel, tokens: Partial<AuthVerifierTokens> = {}): AuthVerifierTokens {
  const resolved = {...DEFAULT_VERIFIER_TOKENS, ...tokens}
  Application.container.setValue(resolved.local, new LocalVerifier(kernel))
  Application.container.setValue(resolved.jwt, new JwtVerifier(kernel))
  Application.container.setValue(resolved.apiKey, new ApiKeyVerifier(kernel))
  return resolved
}

export function createLocalVerifier(kernel: AuthKernel): AuthVerifyCallable {
  return new LocalVerifier(kernel).verify.bind(new LocalVerifier(kernel))
}

export function createJwtVerifier(kernel: AuthKernel): AuthVerifyCallable {
  return new JwtVerifier(kernel).verify.bind(new JwtVerifier(kernel))
}

export function createApiKeyVerifier(kernel: AuthKernel): AuthVerifyCallable {
  return new ApiKeyVerifier(kernel).verify.bind(new ApiKeyVerifier(kernel))
}

/**
 * Optional cookie-session store backed by the durable sessions of capability
 * 002. Revoking a business session calls `revoke()` so a still-valid browser
 * cookie cannot outlive the authoritative session.
 */
export class DurableSessionStore implements AuthSessionStoreInterface {
  readonly name = "raiton-auth-durable"
  private readonly sessions = new Map<string, AuthSessionInterface>()
  private readonly byBusinessSession = new Map<string, Set<string>>()

  async get(id: string): Promise<AuthSessionInterface | undefined> {
    const session = this.sessions.get(id)
    if (!session) return undefined
    if (session.expiresAt <= Date.now()) {
      await this.delete(id)
      return undefined
    }
    return session
  }

  async set(session: AuthSessionInterface): Promise<void> {
    this.sessions.set(session.id, session)
    const businessId = session.data?.durableSessionId
    if (typeof businessId === "string") {
      const ids = this.byBusinessSession.get(businessId) ?? new Set<string>()
      ids.add(session.id)
      this.byBusinessSession.set(businessId, ids)
    }
  }

  async delete(id: string): Promise<void> {
    const session = this.sessions.get(id)
    this.sessions.delete(id)
    const businessId = session?.data?.durableSessionId
    if (typeof businessId === "string") this.byBusinessSession.get(businessId)?.delete(id)
  }

  async touch(session: AuthSessionInterface): Promise<void> {
    session.lastUsedAt = Date.now()
    this.sessions.set(session.id, session)
  }

  async clear(): Promise<void> {
    this.sessions.clear()
    this.byBusinessSession.clear()
  }

  async available(): Promise<boolean> {
    return true
  }

  /** Invalidate every browser session projected from a durable session. */
  async revoke(businessSessionId: string): Promise<void> {
    for (const id of this.byBusinessSession.get(businessSessionId) ?? []) {
      await this.delete(id)
    }
    this.byBusinessSession.delete(businessSessionId)
  }
}
