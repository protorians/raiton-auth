import {isAuthError, AuthError, AUTH_ERRORS} from "../errors.ts"
import {authHttpError} from "./errors.ts"
import type {RequestContext} from "../services/identity.ts"

export async function run<T>(work: () => Promise<T> | T): Promise<T | Record<string, unknown>> {
  try {
    return await work()
  } catch (error) {
    if (isAuthError(error)) {
      return {
        error: true,
        code: error.code,
        status: error.status,
        statusCode: error.status,
        message: error.message,
        ...(error.details ? {details: error.details} : {}),
        docsUrl: error.docsUrl,
      }
    }
    throw error
  }
}

export function requestContext(context: any): RequestContext {
  const header = (name: string): string | undefined => {
    const headers = context?.req?.headers
    if (!headers) return undefined
    if (typeof headers.get === "function") return headers.get(name) ?? undefined
    return headers[name] ?? undefined
  }
  return {
    ip: context?.req?.ip ?? header("x-forwarded-for"),
    deviceId: header("x-device-id"),
    userAgent: header("user-agent"),
    requestId: context?.state?.requestId,
    correlationId: context?.state?.requestId,
  }
}

export function unauthorized(): never {
  throw authHttpError(
    AUTH_ERRORS.SESSION_MISSING.code,
    AUTH_ERRORS.SESSION_MISSING.status,
    AUTH_ERRORS.SESSION_MISSING.message,
  )
}
