import "reflect-metadata"
import {AuthRuntime, createAuthKernel, type AuthKernel} from "../source/kernel.ts"
import {MemoryAuthAdapter} from "../source/adapters/memory.ts"
import type {AuthModuleConfigInput} from "../source/types.ts"

process.env.AUTH_ACCESS_TOKEN_SECRET = "test-access-secret-at-least-32-characters"
process.env.AUTH_MFA_PEPPER = "test-mfa-pepper"
process.env.AUTH_EXPORT_SECRET = "test-export-secret"

export function kernel(input: AuthModuleConfigInput = {}): AuthKernel {
  AuthRuntime.reset()
  const adapter = new MemoryAuthAdapter()
  const instance = createAuthKernel({
    mode: "multi",
    capabilities: ["identity", "organizations", "access-control", "preferences", "federation", "privacy"],
    notifications: {fallback: "sync"},
    ...input,
  }, {adapter, validateSecrets: false})
  AuthRuntime.use(instance)
  return instance
}
