import type {
  AuthAdapter,
  AuthAuditEvent,
  AuthModuleConfig,
  AuthOperationContext,
  BaseRecord,
  Page,
  Repository,
} from "../types.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {AuthEventPublisher, AuditEventRecorded} from "../events.ts"
import {createPasswordHasher, type PasswordHasher, sha256} from "../utils/crypto.ts"
import {requireSecret} from "../config.ts"

export class LoginThrottle {
  private readonly attempts = new Map<string, {count: number; firstAt: number; lockedUntil?: number}>()

  constructor(private readonly maxAttempts = 5, private readonly windowMs = 900_000, private readonly lockMs = 900_000) {}

  check(key: string): void {
    const entry = this.attempts.get(key)
    if (!entry) return
    const now = Date.now()
    if (entry.lockedUntil && entry.lockedUntil > now) {
      throw new AuthError(AUTH_ERRORS.ACCOUNT_LOCKED, {retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000)})
    }
    if (entry.lockedUntil && entry.lockedUntil <= now) this.attempts.delete(key)
    if (now - entry.firstAt > this.windowMs) this.attempts.delete(key)
  }

  failure(key: string): {locked: boolean; remaining: number} {
    const now = Date.now()
    const entry = this.attempts.get(key)
    if (!entry || now - entry.firstAt > this.windowMs) {
      this.attempts.set(key, {count: 1, firstAt: now})
      return {locked: false, remaining: this.maxAttempts - 1}
    }
    entry.count += 1
    if (entry.count >= this.maxAttempts) {
      entry.lockedUntil = now + this.lockMs
      return {locked: true, remaining: 0}
    }
    return {locked: false, remaining: this.maxAttempts - entry.count}
  }

  success(key: string): void {
    this.attempts.delete(key)
  }

  clear(): void {
    this.attempts.clear()
  }
}

export interface ServiceDependencies {
  config: AuthModuleConfig
  adapter: AuthAdapter
  events: AuthEventPublisher
  hasher: PasswordHasher
  now: () => number
  requestContext?: AuthOperationContext
}

export function createDependencies(config: AuthModuleConfig, adapter: AuthAdapter, now = () => Date.now()): ServiceDependencies {
  return {
    config,
    adapter,
    events: new AuthEventPublisher(),
    hasher: createPasswordHasher(config),
    now,
  }
}

export function iso(now: number): string {
  return new Date(now).toISOString()
}

export function addSeconds(base: number, seconds: number): string {
  return new Date(base + seconds * 1000).toISOString()
}

export function isExpired(value: string | null | undefined, now = Date.now()): boolean {
  return Boolean(value && Date.parse(value) <= now)
}

export function normalizeEmail(value: string): string {
  return value.trim().toLowerCase()
}

export function normalizeUsername(value: string): string {
  return value.trim().toLowerCase()
}

export function normalizePhone(value: string): string {
  return value.replace(/[^\d+]/g, "")
}

export function identifierHash(value: string): string {
  return sha256(value.trim().toLowerCase())
}

export function sanitizeMetadata(input: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!input) return undefined
  const sensitive = /pass(word)?|token|secret|pin|api[-_]?key|authorization|cookie|credential/i
  const output: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(input)) {
    if (sensitive.test(key)) output[key] = "[redacted]"
    else if (value && typeof value === "object") {
      if (Array.isArray(value)) output[key] = value.map(item => typeof item === "object" ? sanitizeMetadata(item as any) : item)
      else output[key] = sanitizeMetadata(value as Record<string, unknown>)
    } else output[key] = value
  }
  return output
}

export function paginate<T>(items: T[], total: number, limit: number, offset: number): Page<T> {
  return {items, total, limit, offset}
}

export function pageBounds(limit?: number, offset?: number): {limit: number; offset: number} {
  return {
    limit: Math.min(200, Math.max(1, limit ?? 50)),
    offset: Math.max(0, offset ?? 0),
  }
}

export function activeRecord<T extends BaseRecord>(record: T): boolean {
  return !record.deletedAt
}

export function assertActive(record: BaseRecord | null | undefined): void {
  if (!record || record.deletedAt) {
    throw new AuthError(AUTH_ERRORS.ACCOUNT_DELETED)
  }
}

export function idOf(value: string | null | undefined, code = AUTH_ERRORS.INVALID_CREDENTIALS): string {
  if (!value) throw new AuthError(code)
  return value
}

export function secret(deps: ServiceDependencies, env: string, field: string): string {
  return requireSecret(env, field)
}

export async function recordAudit(
  deps: ServiceDependencies,
  input: Omit<AuthAuditEvent, "id" | "createdAt" | "updatedAt" | "occurredAt" | "result"> & {
    result?: "success" | "failure"
    occurredAt?: string
  },
  ctx: AuthOperationContext = {},
): Promise<AuthAuditEvent> {
  const event = await deps.adapter.auditEvents.create({
    type: input.type,
    actorId: input.actorId ?? ctx.actorId ?? null,
    tenantId: input.tenantId ?? ctx.tenantId ?? null,
    result: input.result ?? "success",
    occurredAt: input.occurredAt ?? iso(deps.now()),
    ip: input.ip ?? ctx.ip ?? null,
    deviceId: input.deviceId ?? ctx.deviceId ?? null,
    correlationId: input.correlationId ?? ctx.correlationId ?? ctx.requestId ?? null,
    metadata: sanitizeMetadata(input.metadata),
    category: input.category ?? null,
  })
  await deps.events.publish(
    AuditEventRecorded,
    {auditId: event.id, type: event.type, result: event.result},
    {tenantId: event.tenantId, actorId: event.actorId, correlationId: event.correlationId},
  )
  return event
}

export async function recordActivity(
  deps: ServiceDependencies,
  input: {
    userId: string
    tenantId?: string | null
    action: string
    module?: string | null
    description?: string | null
    status?: "success" | "failure"
    details?: Record<string, unknown>
  },
): Promise<void> {
  await deps.adapter.activities.create({
    userId: input.userId,
    tenantId: input.tenantId ?? null,
    action: input.action,
    module: input.module ?? null,
    description: input.description ?? null,
    status: input.status ?? "success",
    occurredAt: iso(deps.now()),
    details: sanitizeMetadata(input.details),
  })
}

export async function assertCapability(deps: ServiceDependencies, capability: string): Promise<void> {
  if (!deps.config.capabilities.includes(capability as any)) {
    throw new AuthError(AUTH_ERRORS.CAPABILITY_UNKNOWN, {capability})
  }
}

export function requireRepository<T extends BaseRecord>(repository: Repository<T> | undefined, name: string): Repository<T> {
  if (!repository || typeof repository.findMany !== "function") {
    throw new AuthError(AUTH_ERRORS.ADAPTER_INCOMPLETE, {missing: name})
  }
  return repository
}
