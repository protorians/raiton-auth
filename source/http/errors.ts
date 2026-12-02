import {ThrowableResponse} from "raiton/framework"

export interface AuthHttpPayload {
  error: true
  code: string
  status: number
  statusCode: number
  message: string
  details?: Record<string, unknown>
}

/**
 * Stop the Raiton middleware chain with the stable @raiton/auth error envelope.
 * Raiton's middleware composer continues to the handler when a middleware only
 * writes a reply, so guards must throw to guarantee fail-closed behaviour.
 */
export class AuthHttpError extends ThrowableResponse {
  constructor(public readonly payload: AuthHttpPayload) {
    super(payload as any, payload.status as any)
  }

  render(): any {
    return this.payload
  }
}

export function authHttpError(code: string, status: number, message: string, details?: Record<string, unknown>): AuthHttpError {
  return new AuthHttpError({
    error: true,
    code,
    status,
    statusCode: status,
    message,
    ...(details ? {details} : {}),
  })
}
