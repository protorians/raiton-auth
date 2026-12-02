import "reflect-metadata"
import {createRouteParametrableDecorator, Middleware} from "raiton/framework"
import {Parametrable} from "raiton/framework"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "./types.ts"
import {AuthRuntime} from "./kernel.ts"
import {hasCapability} from "./config.ts"
import {AuthError, AUTH_ERRORS} from "./errors.ts"
import {authHttpError} from "./http/errors.ts"
import type {RequestContext} from "./services/identity.ts"

export interface GuardContextOptions {
  /** Header carrying the requested tenant. @default 'x-organization-id' */
  header?: string
  /** Allow the tenant to be omitted (personal space / mono-tenant). */
  optional?: boolean
}

function principalOf(context: any): AuthPrincipal | null {
  return (context.state?.authResult?.principal
    ?? context.state?.auth?.result?.principal
    ?? context.state?.principal
    ?? null) as AuthPrincipal | null
}

function headerValue(context: any, name: string): string | null {
  const headers = context.req?.headers
  if (!headers) return null
  if (typeof headers.get === "function") return headers.get(name)
  const direct = headers[name] ?? headers[name.toLowerCase()] ?? headers[name.toUpperCase()]
  if (Array.isArray(direct)) return direct[0] ?? null
  return direct ?? null
}

export function tenantIdOf(context: any, header = "x-organization-id"): string | null {
  return context.state?.tenantId
    ?? context.state?.tenant?.id
    ?? headerValue(context, header)
    ?? (context.state?.principal?.attributes?.tenantId as string | undefined)
    ?? (context.state?.principal?.attributes?.organizationId as string | undefined)
    ?? null
}

function requestContext(context: any): RequestContext {
  return {
    ip: context.req?.ip ?? context.state?.ip ?? headerValue(context, "x-forwarded-for") ?? undefined,
    deviceId: headerValue(context, "x-device-id") ?? undefined,
    userAgent: headerValue(context, "user-agent") ?? undefined,
    requestId: context.state?.requestId,
    correlationId: context.state?.requestId,
  }
}

function deny(_context: any, code: string, status: number, message: string, details?: Record<string, unknown>): void {
  throw authHttpError(code, status, message, details)
}

function denyAuthError(context: any, error: unknown): never {
  const authError = error instanceof AuthError
    ? error
    : new AuthError(AUTH_ERRORS.PERMISSION_DENIED, {message: String((error as any)?.message ?? error)})
  deny(context, authError.code, authError.status, authError.message, authError.details)
  throw authError
}

/**
 * Resolve and verify the effective tenant after Raiton has authenticated the
 * request. The header is only a hint: the server always verifies membership.
 */
export function Tenant(options: GuardContextOptions = {}) {
  const header = options.header ?? "x-organization-id"
  return Middleware(async ({context, next}) => {
    const auth = AuthRuntime.current
    if (!auth) {
      deny(context, AUTH_ERRORS.ADAPTER_MISSING.code, 500, AUTH_ERRORS.ADAPTER_MISSING.message)
      return
    }
    const principal = principalOf(context)
    if (!principal) {
      // A tenant guard is always evaluated after authentication: fail closed
      // rather than allowing an anonymous request in mono-tenant mode.
      deny(context, AUTH_ERRORS.SESSION_MISSING.code, 401, AUTH_ERRORS.SESSION_MISSING.message)
      return
    }
    const requested = tenantIdOf(context, header)
    try {
      if (!requested) {
        if (auth.config.mode === "multi" && !options.optional) {
          throw new AuthError(AUTH_ERRORS.TENANT_REQUIRED)
        }
        if (principal.attributes?.kind === "api-key") {
          throw new AuthError(AUTH_ERRORS.TENANT_REQUIRED)
        }
        const user = await auth.adapter.users.findById(principal.id)
        const organizationId = user?.lastOrganizationId ?? null
        if (organizationId) {
          const view = await auth.organizations.current(principal.id, organizationId)
          context.state.tenant = view
          context.state.tenantId = organizationId
          context.state.authContext = await auth.identity.contextFor(principal.id, organizationId, principal)
        } else {
          context.state.tenant = null
          context.state.tenantId = null
          if (principal.attributes?.kind !== "api-key") {
            context.state.authContext = await auth.identity.contextFor(principal.id, null, principal)
          }
        }
        return next()
      }
      if (principal.attributes?.kind === "api-key") {
        const keyOrganization = principal.attributes.organizationId as string | undefined
        if (!keyOrganization || keyOrganization !== requested) {
          throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
        }
        const organization = await auth.adapter.organizations.findById(requested)
        if (!organization || organization.deletedAt || organization.status !== "active") {
          throw new AuthError(AUTH_ERRORS.TENANT_FORBIDDEN)
        }
        context.state.tenant = {id: organization.id, name: organization.name}
        context.state.tenantId = organization.id
        context.state.authContext = {
          principal,
          user: null,
          tenant: organization,
          membership: null,
          scope: "SELF",
          capabilities: auth.config.capabilities,
          permissions: [],
        }
        return next()
      }
      const access = await auth.organizations.resolveAccess(principal.id, requested, {
        ...requestContext(context),
        actorId: principal.id,
      })
      const role = await auth.accessControl.primaryRole(principal.id, access.roleOrganizationId)
      const view = auth.organizations.view(
        access.organization,
        access.membership.isFounder,
        role?.name ?? null,
        (await auth.adapter.users.findById(principal.id))?.lastOrganizationId ?? null,
      )
      context.state.tenant = view
      context.state.tenantId = requested
      context.state.roleTenantId = access.roleOrganizationId
      context.state.scope = access.scope
      context.state.authContext = {
        principal,
        user: (await auth.adapter.users.findById(principal.id))!,
        tenant: access.organization,
        membership: access.membership,
        scope: access.scope,
        capabilities: auth.config.capabilities,
        permissions: await auth.accessControl.permissionKeys(principal.id, access.roleOrganizationId),
      }
      return next()
    } catch (error) {
      denyAuthError(context, error)
    }
  })
}

function permissionTarget(principal: AuthPrincipal, tenantId: string | null, context?: any): {userId: string; tenantId: string | null} {
  return {
    userId: principal.id,
    tenantId: context?.state?.roleTenantId
      ?? tenantId
      ?? (principal.attributes?.tenantId as string | undefined)
      ?? null,
  }
}

export function Can(domain: string, action: string) {
  return Middleware(async ({context, next}) => {
    const auth = AuthRuntime.current
    const principal = principalOf(context)
    if (!auth || !principal) {
      deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message)
      return
    }
    if (principal.attributes?.kind === "api-key") {
      deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message)
      return
    }
    const target = permissionTarget(principal, tenantIdOf(context), context)
    if (await auth.accessControl.hasPermission(target.userId, target.tenantId, domain, action)) return next()
    deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message, {
      permission: `${domain}:${action}`,
    })
  })
}

export function CanAny(permissions: Array<[string, string]>) {
  return Middleware(async ({context, next}) => {
    const auth = AuthRuntime.current
    const principal = principalOf(context)
    if (!auth || !principal || principal.attributes?.kind === "api-key") {
      deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message)
      return
    }
    const target = permissionTarget(principal, tenantIdOf(context), context)
    for (const [domain, action] of permissions) {
      if (await auth.accessControl.hasPermission(target.userId, target.tenantId, domain, action)) return next()
    }
    deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message, {
      permissions: permissions.map(([domain, action]) => `${domain}:${action}`),
    })
  })
}

export function CanAll(permissions: Array<[string, string]>) {
  return Middleware(async ({context, next}) => {
    const auth = AuthRuntime.current
    const principal = principalOf(context)
    if (!auth || !principal || principal.attributes?.kind === "api-key") {
      deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message)
      return
    }
    const target = permissionTarget(principal, tenantIdOf(context), context)
    for (const [domain, action] of permissions) {
      if (!(await auth.accessControl.hasPermission(target.userId, target.tenantId, domain, action))) {
        deny(context, AUTH_ERRORS.PERMISSION_DENIED.code, 403, AUTH_ERRORS.PERMISSION_DENIED.message, {
          permission: `${domain}:${action}`,
        })
        return
      }
    }
    return next()
  })
}

// Programmatic helpers ------------------------------------------------------

export async function hasPermission(principal: AuthPrincipal, tenant: string | null, domain: string, action: string): Promise<boolean> {
  return AuthRuntime.require().accessControl.hasPermission(principal.id, tenant, domain, action)
}

export async function getEffectivePermissions(principal: AuthPrincipal, tenant: string | null): Promise<Record<string, string[]>> {
  return AuthRuntime.require().accessControl.effectivePermissions(principal.id, tenant)
}

export async function assertCan(principal: AuthPrincipal, tenant: string | null, domain: string, action: string): Promise<void> {
  await AuthRuntime.require().accessControl.assertCan(principal.id, tenant, domain, action)
}

export async function requireCapability(capability: string): Promise<void> {
  if (!hasCapability(AuthRuntime.require().config, capability)) {
    throw new AuthError(AUTH_ERRORS.CAPABILITY_UNKNOWN, {capability})
  }
}

export function currentBusinessContext(context: any): BusinessAuthContext | null {
  return context.state?.authContext ?? null
}

/** Inject the business context attached by `@Tenant()`. */
export function AuthContext(): ParameterDecorator {
  return createRouteParametrableDecorator(
    Parametrable.CUSTOM,
    (context: any) => context.state?.authContext ?? null,
  )() as ParameterDecorator
}

/** Inject the verified tenant view attached by `@Tenant()`. */
export function TenantContext(): ParameterDecorator {
  return createRouteParametrableDecorator(
    Parametrable.CUSTOM,
    (context: any) => context.state?.tenant ?? null,
  )() as ParameterDecorator
}

export function currentPrincipal(context: any): AuthPrincipal | null {
  return principalOf(context)
}

export {principalOf as getCurrentPrincipal, tenantIdOf as getCurrentTenantId}
